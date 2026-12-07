#!/usr/bin/env python3
"""Generates Papay's static HTML pages (shared <head>, shell)."""
import pathlib, sys

ROOT = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else pathlib.Path(__file__).resolve().parent.parent

CSP = ("default-src 'self'; "
       "script-src 'self' https://cdn.jsdelivr.net; "
       "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
       "font-src 'self' https://fonts.gstatic.com; "
       "img-src 'self' data: blob:; media-src 'self' blob:; "
       "connect-src 'self' https://*.supabase.co wss://*.supabase.co http://localhost:* http://127.0.0.1:* ws://localhost:* ws://127.0.0.1:*; "
       "base-uri 'self'; form-action 'self'")

def head(title, css, prefix="../", desc="Papay - dompet digital. Bayar lebih mudah, hidup lebih praktis."):
    links = "\n  ".join(f'<link rel="stylesheet" href="{prefix}css/{c}.css">' for c in ["style", "components", *css])
    return f"""<!doctype html>
<html lang="id">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
  <meta http-equiv="Content-Security-Policy" content="{CSP}">
  <meta name="referrer" content="strict-origin-when-cross-origin">
  <meta name="description" content="{desc}">
  <meta name="theme-color" content="#1769E8">
  <title>{title}</title>
  <link rel="icon" href="{prefix}assets/icons/favicon.svg" type="image/svg+xml">
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&display=swap">
  {links}
  <script type="module" src="{prefix}js/app.js"></script>
</head>"""

def app_page(page, title, main, css=("dashboard",), main_class="", body_class=""):
    body_cls = f' class="{body_class}"' if body_class else ""
    return f"""{head(title + " - Papay", list(css))}
<body data-page="{page}"{body_cls}>
  <div class="app">
    <aside class="sidebar" id="sidebar"></aside>
    <main class="app-main {main_class}" id="main">
{main}
    </main>
  </div>
  <nav class="bottom-nav" id="bottom-nav"></nav>
</body>
</html>
"""

def back_header(title, href="dashboard.html", center=True, action=""):
    cls = "page-header page-header--center" + (" has-action" if action else "")
    return f"""      <header class="{cls}">
        <a class="icon-btn back hide-desktop" href="{href}" aria-label="Kembali"><i data-icon="chevron-left" data-size="24"></i></a>
        <h1>{title}</h1>{action}
      </header>"""

def auth_art():
    return """    <aside class="auth-art" aria-hidden="true">
      <div class="art-brand"><img src="../assets/images/logo.svg" width="40" height="40" alt="" class="logo-mark">Papay</div>
      <div class="art-copy">
        <h2>Bayar lebih mudah, hidup lebih praktis.</h2>
        <p>Satu dompet digital untuk top up, transfer antar pengguna dan pembayaran QRIS.</p>
        <ul class="art-points">
          <li><span><i data-icon="scan" data-size="18"></i></span>Scan QRIS dalam hitungan detik</li>
          <li><span><i data-icon="send" data-size="18"></i></span>Kirim uang ke sesama pengguna Papay</li>
          <li><span><i data-icon="shield-check" data-size="18"></i></span>Transaksi aman dan tercatat rapi</li>
        </ul>
      </div>
      <p class="art-foot">Aplikasi simulasi. Tidak memproses uang sungguhan.</p>
    </aside>"""

pages = {}

# ---------------------------------------------------------------- Welcome
pages["index.html"] = f"""{head("Papay - Bayar lebih mudah, hidup lebih praktis", ["auth"], prefix="")}
<body data-page="welcome">
  <div class="auth">
{auth_art().replace('../', '')}
    <main class="auth-panel">
      <span class="auth-blob"></span>
      <div class="auth-inner">
        <div class="brand">
          <img src="assets/images/logo.svg" width="104" height="104" alt="" class="logo-mark">
          <h1 class="brand-name">Papay</h1>
          <p class="brand-tagline">Bayar lebih mudah,<br>hidup lebih praktis</p>
        </div>
        <div class="auth-actions">
          <a class="btn btn-primary btn-lg btn-block" href="pages/login.html">Login</a>
          <a class="btn btn-outline btn-lg btn-block" href="pages/register.html">Register</a>
          <p class="or-divider">atau</p>
          <button type="button" class="btn btn-google btn-lg btn-block" data-google>
            <svg width="20" height="20" viewBox="0 0 48 48" aria-hidden="true"><path fill="#FFC107" d="M43.6 20.5H42V20H24v8h11.3C33.7 32.7 29.2 36 24 36c-6.6 0-12-5.4-12-12s5.4-12 12-12c3.1 0 5.8 1.2 7.9 3.1l5.7-5.7C34 6.1 29.3 4 24 4 12.9 4 4 12.9 4 24s8.9 20 20 20 20-8.9 20-20c0-1.3-.1-2.4-.4-3.5z"/><path fill="#FF3D00" d="m6.3 14.7 6.6 4.8C14.7 15.1 19 12 24 12c3.1 0 5.8 1.2 7.9 3.1l5.7-5.7C34 6.1 29.3 4 24 4 16.3 4 9.7 8.3 6.3 14.7z"/><path fill="#4CAF50" d="M24 44c5.2 0 9.9-2 13.4-5.2l-6.2-5.2C29.2 35.1 26.7 36 24 36c-5.2 0-9.6-3.3-11.3-8l-6.5 5C9.5 39.6 16.2 44 24 44z"/><path fill="#1976D2" d="M43.6 20.5H42V20H24v8h11.3c-.8 2.2-2.2 4.2-4.1 5.6l6.2 5.2C37 39.2 44 34 44 24c0-1.3-.1-2.4-.4-3.5z"/></svg>
            Continue with Google
          </button>
        </div>
      </div>
    </main>
  </div>
</body>
</html>
"""

GOOGLE_BTN = pages["index.html"].split('<button type="button" class="btn btn-google')[1].split("</button>")[0]
GOOGLE_BTN = '<button type="button" class="btn btn-google btn-block' + GOOGLE_BTN + "</button>"

def field(id_, label, icon, type_="text", auto="", extra="", toggle=False, placeholder=None):
    ph = placeholder or label
    tog = f'<button type="button" class="input-action" data-toggle-password="#{id_}"></button>' if toggle else ""
    return f"""          <div class="field">
            <label for="{id_}" class="sr-only">{label}</label>
            <div class="input-wrap"><i data-icon="{icon}"></i><input id="{id_}" name="{id_}" type="{type_}" placeholder="{ph}" autocomplete="{auto}" {extra}>{tog}</div>
          </div>"""

def auth_page(page, title, body, back="../index.html"):
    return f"""{head(title + " - Papay", ["auth"])}
<body data-page="{page}">
  <div class="auth">
{auth_art()}
    <main class="auth-panel">
      <a class="icon-btn auth-back" href="{back}" aria-label="Kembali"><i data-icon="chevron-left" data-size="24"></i></a>
      <span class="auth-blob"></span>
      <div class="auth-inner">
{body}
      </div>
    </main>
  </div>
</body>
</html>
"""

BRAND_SM = lambda tagline: f"""        <div class="brand brand--sm">
          <img src="../assets/images/logo.svg" width="88" height="88" alt="" class="logo-mark">
          <h1 class="brand-name">Papay</h1>
          <p class="brand-tagline">{tagline}</p>
        </div>"""

pages["pages/login.html"] = auth_page("login", "Login", f"""{BRAND_SM("Masuk ke akun Anda<br>untuk melanjutkan transaksi")}
        <form class="auth-form" id="login-form" novalidate>
          <div class="form-message" hidden></div>
{field("email", "Email Address", "mail", "email", "email", 'required inputmode="email"')}
{field("password", "Password", "lock", "password", "current-password", "required", toggle=True)}
          <div class="auth-row"><a href="forgot-password.html">Lupa password?</a></div>
          <button type="submit" class="btn btn-primary btn-lg btn-block">Login</button>
          <p class="or-divider">atau</p>
          {GOOGLE_BTN.replace('btn-google btn-block', 'btn-google btn-lg btn-block')}
        </form>
        <p class="auth-foot">Belum punya akun? <a href="register.html">Register</a></p>""")

pages["pages/register.html"] = auth_page("register", "Register", f"""{BRAND_SM("Buat akun baru<br>untuk mulai bertransaksi")}
        <form class="auth-form" id="register-form" novalidate>
          <div class="form-message" hidden></div>
{field("full_name", "Full Name", "user", "text", "name", 'required maxlength="100"')}
{field("email", "Email Address", "mail", "email", "email", 'required inputmode="email"')}
{field("password", "Password", "lock", "password", "new-password", 'required minlength="8"', toggle=True)}
          <div class="pw-meter" data-score="0" aria-live="polite"><div class="bars"><span></span><span></span><span></span><span></span></div><span class="pw-meter-label"></span></div>
          <div class="field">
            <label class="check"><input type="checkbox" id="terms"> <span>Saya menyetujui Syarat &amp; Ketentuan serta Kebijakan Privasi Papay.</span></label>
          </div>
          <button type="submit" class="btn btn-primary btn-lg btn-block">Register</button>
        </form>
        <p class="auth-foot">Sudah punya akun? <a href="login.html">Login</a></p>""")

pages["pages/forgot-password.html"] = auth_page("forgot", "Lupa Password", f"""{BRAND_SM("Lupa password?<br>Kami kirimkan tautan reset ke email Anda")}
        <form class="auth-form" id="forgot-form" novalidate>
          <div class="form-message" hidden></div>
{field("email", "Email Address", "mail", "email", "email", 'required inputmode="email"')}
          <button type="submit" class="btn btn-primary btn-lg btn-block">Kirim Tautan Reset</button>
        </form>
        <p class="auth-foot">Ingat password? <a href="login.html">Login</a></p>""", back="login.html")

pages["pages/reset-password.html"] = auth_page("reset", "Reset Password", f"""{BRAND_SM("Buat password baru<br>untuk akun Papay Anda")}
        <form class="auth-form" id="reset-form" novalidate>
          <div class="form-message" hidden></div>
{field("password", "Password baru", "lock", "password", "new-password", 'required minlength="8"', toggle=True)}
{field("password_confirm", "Konfirmasi password", "lock", "password", "new-password", "required")}
          <button type="submit" class="btn btn-primary btn-lg btn-block">Simpan Password</button>
        </form>""", back="login.html")

# ---------------------------------------------------------------- Dashboard
BALANCE_CARD = lambda actions: f"""        <section class="balance-card" id="balance-card" aria-label="Saldo Papay">
          <div class="balance-top">
            <div>
              <p class="balance-label">Saldo Papay <button type="button" class="balance-toggle" data-toggle-balance></button></p>
              <p class="balance-amount" data-balance aria-live="polite">Rp ...</p>
            </div>
            <img class="wallet-art" src="../assets/images/wallet-card.svg" alt="" width="56" height="48">
          </div>
{actions}
        </section>"""

pages["pages/dashboard.html"] = app_page("dashboard", "Beranda", f"""      <header class="dash-head">
        <div>
          <h1 id="greeting-name">Halo!</h1>
          <p>Selamat datang di Papay <i data-icon="sparkles" data-size="16"></i></p>
        </div>
        <div class="dash-head-actions">
          <a class="icon-btn notif-btn sec-btn" href="security-center.html" aria-label="Pusat Keamanan" id="sec-btn"><i data-icon="shield-check" data-size="24"></i><span class="notif-dot" id="sec-dot" hidden></span></a>
          <a class="icon-btn notif-btn" href="notifications.html" aria-label="Notifikasi"><i data-icon="bell" data-size="24"></i><span class="notif-dot" id="notif-dot" hidden></span></a>
        </div>
      </header>
      <div class="dash-grid">
        <div class="dash-col-main">
{BALANCE_CARD('''          <div class="balance-actions"><a class="btn btn-white" href="topup.html">Top Up</a></div>''')}
          <nav class="quick-actions" aria-label="Aksi cepat">
            <a class="qa" href="scan.html"><span class="qa-icon"><i data-icon="scan" data-size="26"></i></span>Scan</a>
            <a class="qa" href="transfer.html"><span class="qa-icon"><i data-icon="send" data-size="26"></i></span>Kirim</a>
            <a class="qa" href="topup.html"><span class="qa-icon"><i data-icon="circle-plus" data-size="26"></i></span>Top Up</a>
            <a class="qa" href="history.html"><span class="qa-icon"><i data-icon="history" data-size="26"></i></span>Riwayat</a>
          </nav>
          <section class="promo" aria-label="Promo">
            <div>
              <h3>Bayar apa pun lebih mudah dengan Papay!</h3>
              <a class="btn" href="scan.html">Coba Sekarang</a>
            </div>
            <img class="promo-art" src="../assets/images/promo-phone.svg" alt="" width="120" height="104">
          </section>
        </div>
        <div class="dash-col-side">
          <section class="section" aria-labelledby="sec-title">
            <div class="section-head"><h2 id="sec-title">Keamanan Akun</h2><a class="link-more" href="security-center.html">Pusat Keamanan <i data-icon="chevron-right" data-size="16"></i></a></div>
            <a class="card sec-card" href="security-center.html" id="sec-status" aria-live="polite">
              <span class="sec-card-icon"><i data-icon="shield-check" data-size="22"></i></span>
              <span class="sec-card-body"><strong>Memeriksa status…</strong><small>&nbsp;</small></span>
            </a>
          </section>
          <section class="section">
            <div class="section-head"><h2>Transaksi Terbaru</h2><a class="link-more" href="history.html">Lihat Semua <i data-icon="chevron-right" data-size="16"></i></a></div>
            <div class="card list-card" id="recent-tx"></div>
          </section>
        </div>
      </div>""", css=("dashboard", "security"))

# ---------------------------------------------------------------- Security Center
pages["pages/security-center.html"] = app_page("security-center", "Pusat Keamanan", f"""{back_header("Pusat Keamanan", "dashboard.html")}
      <p class="sc-summary" id="sc-summary" role="status"></p>
      <div id="sc-root" aria-live="polite"></div>""", css=("dashboard", "security"), main_class="app-main--narrow")

# ---------------------------------------------------------------- Wallet
pages["pages/wallet.html"] = app_page("wallet", "Wallet", f"""      <header class="page-header">
        <h1>Wallet</h1>
        <a class="icon-btn" href="payment.html" aria-label="Metode pembayaran"><i data-icon="wallet" data-size="24"></i></a>
      </header>
      <div class="wallet-grid">
        <div>
{BALANCE_CARD('''          <div class="balance-actions balance-actions--split">
            <a class="btn btn-white" href="topup.html">Top Up</a>
            <button type="button" class="btn btn-soft" id="withdraw-btn">Tarik Saldo</button>
          </div>''')}
          <div class="stats">
            <div class="card stat"><span class="tx-icon tx-icon--in"><i data-icon="arrow-down" data-size="18"></i></span><div><small>Masuk 30 hari</small><strong id="stat-in">-</strong></div></div>
            <div class="card stat"><span class="tx-icon tx-icon--out"><i data-icon="arrow-up" data-size="18"></i></span><div><small>Keluar 30 hari</small><strong id="stat-out">-</strong></div></div>
          </div>
          <section class="section">
            <a class="menu-row" href="transfer.html"><span class="menu-icon menu-icon--soft"><i data-icon="send"></i></span><span class="menu-text"><strong>Kirim ke pengguna Papay</strong><small>Gratis, instan, pakai email penerima</small></span><i data-icon="chevron-right"></i></a>
          </section>
        </div>
        <section class="section">
          <div class="section-head"><h2>Riwayat Saldo</h2><a class="link-more" href="history.html">Lihat Semua <i data-icon="chevron-right" data-size="16"></i></a></div>
          <div class="tabs" role="tablist" aria-label="Filter riwayat">
            <button type="button" class="tab is-active" role="tab" aria-selected="true" data-filter="all">Semua</button>
            <button type="button" class="tab" role="tab" aria-selected="false" data-filter="credit">Masuk</button>
            <button type="button" class="tab" role="tab" aria-selected="false" data-filter="debit">Keluar</button>
          </div>
          <div class="card list-card" id="balance-history" style="margin-top:12px"></div>
        </section>
      </div>""")

# ---------------------------------------------------------------- History
pages["pages/history.html"] = app_page("history", "Riwayat", f"""{back_header("Riwayat Transaksi")}
      <div class="filters">
        <div class="field search">
          <label for="history-search" class="sr-only">Cari transaksi</label>
          <div class="input-wrap"><i data-icon="search"></i><input id="history-search" type="search" placeholder="Cari merchant, penerima, atau kode" autocomplete="off"></div>
        </div>
        <div class="chip-row" role="group" aria-label="Kategori">
          <button type="button" class="chip" data-category="all">Semua</button>
          <button type="button" class="chip" data-category="topup">Top Up</button>
          <button type="button" class="chip" data-category="transfer">Transfer</button>
          <button type="button" class="chip" data-category="payment">Pembayaran</button>
          <button type="button" class="chip" data-category="withdraw">Tarik Saldo</button>
        </div>
        <div class="date-row">
          <div class="field"><label for="date-from">Dari</label><div class="input-wrap"><input id="date-from" type="date"></div></div>
          <div class="field"><label for="date-to">Sampai</label><div class="input-wrap"><input id="date-to" type="date"></div></div>
          <button type="button" class="btn btn-ghost btn-sm" id="reset-filters" style="min-height:44px">Reset</button>
        </div>
      </div>
      <div class="history-meta"><span id="history-summary"></span></div>
      <div id="history-list"></div>
      <button type="button" class="btn btn-outline" id="load-more" hidden>Muat lebih banyak</button>""", main_class="app-main--narrow")

# ---------------------------------------------------------------- Payment methods
def menu_row(href, icon, title, sub):
    return f"""        <a class="menu-row" href="{href}"><span class="menu-icon"><i data-icon="{icon}" data-size="28"></i></span><span class="menu-text"><strong>{title}</strong><small>{sub}</small></span><i data-icon="chevron-right"></i></a>"""

pages["pages/payment.html"] = app_page("payment", "Metode Pembayaran", f"""{back_header("Metode Pembayaran", "settings.html")}
      <div class="menu-list">
{menu_row("scan.html", "qr-code", "QRIS", "Scan QR Code")}
{menu_row("topup.html?method=virtual_account", "landmark", "Virtual Account", "BCA, BNI, BRI, etc.")}
{menu_row("topup.html?method=ewallet", "wallet", "E-Wallet", "GoPay, OVO, DANA, etc.")}
{menu_row("transfer.html", "arrow-left-right", "Transfer Papay", "Transfer antar pengguna")}
{menu_row("topup.html?method=bank_transfer", "credit-card", "Transfer Bank", "Top up dari rekening bank")}
      </div>
      <section class="section">
        <div class="section-head"><h2>Metode Tersimpan</h2><button type="button" class="link-more" id="add-method"><i data-icon="plus" data-size="16"></i> Tambah</button></div>
        <div class="menu-list" id="saved-methods"></div>
      </section>
      <p class="hint-box section"><i data-icon="shield-check" data-size="26"></i><span>Pembayaran aman dengan Papay. Nomor kartu tidak pernah disimpan utuh.</span></p>""", main_class="app-main--narrow")

# ---------------------------------------------------------------- Scan (full-screen, no shell)
pages["pages/scan.html"] = f"""{head("Scan QR - Papay", ["dashboard"])}
<body data-page="scan" class="scan-page">
  <main class="scanner">
    <video id="scan-video" playsinline muted></video>
    <header class="scan-top">
      <a class="icon-btn" href="dashboard.html" aria-label="Tutup"><i data-icon="x" data-size="24"></i></a>
      <h1>Scan QR</h1>
      <button type="button" class="icon-btn" data-torch aria-label="Senter"><i data-icon="zap" data-size="22"></i></button>
    </header>
    <section class="scan-center">
      <div class="scan-frame" aria-hidden="true">
        <span class="corner tl"></span><span class="corner tr"></span><span class="corner bl"></span><span class="corner br"></span>
        <span class="scan-placeholder"><i data-icon="qr-code" data-size="120"></i></span>
        <span class="scan-line"></span>
      </div>
      <p id="scan-status" aria-live="polite">Arahkan kamera ke<br>QR yang ingin dibayar</p>
    </section>
    <footer class="scan-bottom">
      <button type="button" class="torch-btn" data-torch aria-label="Nyalakan senter"><i data-icon="flashlight" data-size="24"></i></button>
      <div class="scan-tools">
        <label class="btn btn-sm file-btn"><i data-icon="image" data-size="18"></i> Galeri<input type="file" id="scan-upload" accept="image/*"></label>
        <button type="button" class="btn btn-sm btn-primary" id="scan-demo"><i data-icon="store" data-size="18"></i> QR Demo</button>
      </div>
    </footer>
  </main>
</body>
</html>
"""

# ---------------------------------------------------------------- Top up
pages["pages/topup.html"] = app_page("topup", "Top Up", f"""{back_header("Top Up Wallet")}
      <div class="balance-line"><span>Saldo saat ini</span><strong id="topup-balance">-</strong></div>
      <div class="menu-list section" style="margin-top:16px">
        <button type="button" class="menu-row" data-topup-method="ewallet"><span class="menu-icon"><i data-icon="wallet" data-size="28"></i></span><span class="menu-text"><strong>E-Wallet</strong><small>GoPay, OVO, DANA, etc.</small></span><i data-icon="chevron-right"></i></button>
        <button type="button" class="menu-row" data-topup-method="bank_transfer"><span class="menu-icon"><i data-icon="landmark" data-size="28"></i></span><span class="menu-text"><strong>Bank Transfer</strong><small>BCA, BNI, BRI, etc.</small></span><i data-icon="chevron-right"></i></button>
        <button type="button" class="menu-row" data-topup-method="virtual_account"><span class="menu-icon"><i data-icon="landmark" data-size="28"></i></span><span class="menu-text"><strong>Virtual Account</strong><small>BCA, BNI, BRI, etc.</small></span><i data-icon="chevron-right"></i></button>
      </div>
      <p class="hint-box section"><i data-icon="info" data-size="26"></i><span>Top up akan diproses secara instan.</span></p>""", main_class="app-main--narrow")

# ---------------------------------------------------------------- Transfer
pages["pages/transfer.html"] = app_page("transfer", "Kirim Uang", f"""{back_header("Kirim Uang")}
      <form id="transfer-form" class="stack" novalidate>
        <div class="balance-line"><span>Saldo tersedia</span><strong id="tf-balance">-</strong></div>
        <div class="field">
          <label for="recipient">Email penerima</label>
          <div class="inline-field">
            <div class="input-wrap"><i data-icon="mail"></i><input id="recipient" type="email" inputmode="email" placeholder="nama@email.com" autocomplete="off"></div>
            <button type="button" class="btn btn-soft" id="check-recipient">Cek</button>
          </div>
        </div>
        <div class="recipient-card" id="recipient-card" hidden></div>
        <div class="field">
          <label for="tf-amount">Nominal</label>
          <div class="input-wrap input-wrap--amount input-wrap--xl"><span class="prefix">Rp</span><input id="tf-amount" placeholder="0" autocomplete="off"></div>
          <div class="quick-amounts">
            <button type="button" class="chip" data-quick="25000">Rp 25.000</button>
            <button type="button" class="chip" data-quick="50000">Rp 50.000</button>
            <button type="button" class="chip" data-quick="100000">Rp 100.000</button>
          </div>
        </div>
        <div class="field">
          <label for="tf-note">Catatan (opsional)</label>
          <div class="input-wrap"><i data-icon="file-text"></i><input id="tf-note" maxlength="100" placeholder="Contoh: Bayar makan siang"></div>
        </div>
        <button type="submit" class="btn btn-primary btn-lg btn-block">Lanjutkan</button>
        <p class="hint-box"><i data-icon="shield-check" data-size="22"></i><span>Saldo dan penerima diverifikasi di server sebelum transfer diproses.</span></p>
      </form>""", main_class="app-main--narrow")

# ---------------------------------------------------------------- Success (no shell)
pages["pages/success.html"] = f"""{head("Transaksi Berhasil - Papay", ["dashboard"])}
<body data-page="success">
  <main class="success-page">
    <section class="success" id="success" aria-live="polite">
      <div class="success-badge" aria-hidden="true">
        <span class="confetti"></span><span class="confetti"></span><span class="confetti"></span><span class="confetti"></span><span class="confetti"></span>
        <span class="success-check"><i data-icon="check" data-size="52"></i></span>
      </div>
      <h1 data-headline>Transaksi Berhasil!</h1>
      <p class="success-amount" data-amount></p>
      <p class="success-thanks">Terima kasih telah<br>menggunakan <strong>Papay.</strong></p>
      <dl class="detail-list" data-rows></dl>
      <a class="btn btn-primary btn-lg btn-block" href="dashboard.html">Kembali ke Beranda</a>
      <a class="link-more" href="history.html">Lihat Riwayat <i data-icon="chevron-right" data-size="16"></i></a>
    </section>
  </main>
</body>
</html>
"""

# ---------------------------------------------------------------- Profile
pages["pages/profile.html"] = app_page("profile", "Profil", f"""      <header class="page-header">
        <h1>Profil Saya</h1>
        <a class="icon-btn" href="settings.html" aria-label="Pengaturan"><i data-icon="settings" data-size="24"></i></a>
      </header>
      <div class="profile-grid">
        <section class="card profile-head">
          <span class="avatar avatar--lg" id="profile-avatar">P</span>
          <h2 id="profile-name">-</h2>
          <p id="profile-email">-</p>
          <div class="profile-meta">
            <span class="pill"><i data-icon="shield-check" data-size="14"></i> Terverifikasi</span>
            <span class="pill"><i data-icon="wallet" data-size="14"></i> ID <span id="profile-wallet-id">-</span></span>
          </div>
          <p class="muted" id="profile-since" style="margin-top:10px;font-size:13px"></p>
        </section>
        <section class="section card card-pad">
          <h2 style="font-size:17px;margin-bottom:14px">Edit Profil</h2>
          <form id="profile-form" class="stack" novalidate>
            <div class="field"><label for="full_name">Nama lengkap</label><div class="input-wrap"><i data-icon="user"></i><input id="full_name" maxlength="100" autocomplete="name"></div></div>
            <div class="field"><label for="email">Email</label><div class="input-wrap"><i data-icon="mail"></i><input id="email" type="email" readonly></div><p class="field-hint">Email digunakan untuk login dan menerima transfer.</p></div>
            <div class="field"><label for="phone">Nomor HP</label><div class="input-wrap"><i data-icon="phone"></i><input id="phone" type="tel" inputmode="tel" placeholder="08xxxxxxxxxx" autocomplete="tel"></div></div>
            <button type="submit" class="btn btn-primary btn-block">Simpan Perubahan</button>
          </form>
          <div class="settings-list" style="margin-top:12px">
            <a class="settings-row" href="settings.html"><i data-icon="settings"></i><span class="label">Pengaturan</span><i data-icon="chevron-right"></i></a>
            <a class="settings-row" href="payment.html"><i data-icon="credit-card"></i><span class="label">Metode Pembayaran</span><i data-icon="chevron-right"></i></a>
          </div>
          <button type="button" class="btn btn-danger-soft btn-block logout-btn hide-desktop" data-logout><i data-icon="log-out"></i> Logout</button>
        </section>
      </div>""")

# ---------------------------------------------------------------- Settings
def srow(id_or_href, icon, label, is_link=False):
    if is_link:
        return f'          <a class="settings-row" href="{id_or_href}"><i data-icon="{icon}" data-size="22"></i><span class="label">{label}</span><i data-icon="chevron-right"></i></a>'
    return f'          <button type="button" class="settings-row" id="{id_or_href}"><i data-icon="{icon}" data-size="22"></i><span class="label">{label}</span><i data-icon="chevron-right"></i></button>'

pages["pages/settings.html"] = app_page("settings", "Pengaturan", f"""{back_header("Pengaturan", "profile.html")}
      <a class="card settings-user" href="profile.html" style="text-decoration:none">
        <span class="avatar" id="settings-avatar">P</span>
        <span class="menu-text"><strong id="settings-name">-</strong><small id="settings-email">-</small></span>
        <i data-icon="chevron-right"></i>
      </a>
      <nav class="settings-list" aria-label="Pengaturan">
{srow("profile.html", "user", "Profil Saya", True)}
{srow("open-security", "shield-check", "Keamanan")}
{srow("security-center.html", "shield-check", "Pusat Keamanan", True)}
{srow("open-simulation", "shield-alert", "Simulasi Keamanan")}
{srow("open-notifications", "bell", "Notifikasi")}
{srow("payment.html", "credit-card", "Metode Pembayaran", True)}
{srow("open-help", "circle-help", "Bantuan &amp; FAQ")}
{srow("open-about", "info", "Tentang Papay")}
          <a class="settings-row" href="admin.html" id="open-admin" hidden><i data-icon="layout-dashboard" data-size="22"></i><span class="label">Admin Dashboard</span><i data-icon="chevron-right"></i></a>
          <a class="settings-row" href="#" id="open-lab" target="_blank" rel="noopener" hidden><i data-icon="flask-conical" data-size="22"></i><span class="label">Papay Security Lab</span><i data-icon="chevron-right"></i></a>
      </nav>
      <button type="button" class="btn btn-danger-soft btn-lg btn-block logout-btn" data-logout><i data-icon="log-out" data-size="22"></i> Logout</button>""", main_class="app-main--narrow")

# ---------------------------------------------------------------- Notifications
pages["pages/notifications.html"] = app_page("notifications", "Notifikasi", f"""{back_header("Notifikasi", "dashboard.html", action='<button type="button" class="link-more" id="mark-all">Tandai dibaca</button>')}
      <div class="notif-list" id="notif-list"></div>""", main_class="app-main--narrow")

# ---------------------------------------------------------------- Admin Dashboard
# Visible to everyone as a file, but the data comes only from admin_* RPCs that
# check the role in the database; non-admins are redirected by app.js.
pages["pages/admin.html"] = app_page("admin", "Admin Dashboard", """      <header class="admin-head">
        <div>
          <p class="admin-eyebrow"><i data-icon="shield-check" data-size="14"></i> Admin</p>
          <h1>Admin Dashboard</h1>
          <p class="muted">Ringkasan aplikasi, pengguna dan keamanan. Hanya angka agregat dan data profil dasar yang ditampilkan; saldo dan transaksi pengguna tetap privat.</p>
        </div>
        <button type="button" class="btn btn-outline btn-sm" id="admin-refresh"><i data-icon="refresh-cw" data-size="16"></i> Muat ulang</button>
      </header>
      <section aria-label="Ringkasan">
        <div class="admin-stats" id="admin-stats"></div>
      </section>
      <div class="admin-grid">
        <section class="card card-pad" aria-labelledby="admin-status-title">
          <div class="section-head"><h2 id="admin-status-title">Status sistem</h2></div>
          <ul class="admin-status" id="admin-status"></ul>
        </section>
        <section class="card card-pad" aria-labelledby="admin-security-title">
          <div class="section-head"><h2 id="admin-security-title">Keamanan</h2><span id="admin-lab-link"></span></div>
          <div id="admin-security"></div>
        </section>
      </div>
      <section class="card card-pad admin-section" aria-labelledby="admin-users-title">
        <div class="section-head"><h2 id="admin-users-title">Manajemen pengguna</h2></div>
        <form class="admin-filters" id="admin-user-filters" role="search">
          <div class="input-wrap"><i data-icon="search"></i><label for="f-search" class="sr-only">Cari pengguna</label><input id="f-search" type="search" placeholder="Cari nama, email atau user ID" maxlength="100" autocomplete="off"></div>
          <div class="admin-filter-row">
            <div class="input-wrap"><label for="f-role" class="sr-only">Role</label><select id="f-role"><option value="">Semua role</option><option value="user">User</option><option value="admin">Admin</option></select><i data-icon="chevron-down"></i></div>
            <div class="input-wrap"><label for="f-status" class="sr-only">Status</label><select id="f-status"><option value="">Semua status</option><option value="active">Aktif</option><option value="suspended">Ditangguhkan</option></select><i data-icon="chevron-down"></i></div>
            <div class="input-wrap"><label for="f-consent" class="sr-only">Persetujuan simulasi</label><select id="f-consent"><option value="">Semua simulasi</option><option value="true">Setuju simulasi</option><option value="false">Belum setuju</option></select><i data-icon="chevron-down"></i></div>
          </div>
        </form>
        <div class="admin-table-wrap">
          <table class="admin-table">
            <thead><tr><th scope="col">Pengguna</th><th scope="col">User ID</th><th scope="col">Role</th><th scope="col">Status</th><th scope="col">Simulasi</th><th scope="col">Dibuat</th><th scope="col">Login terakhir</th></tr></thead>
            <tbody id="admin-users-body"></tbody>
          </table>
        </div>
        <div class="admin-pager">
          <span class="muted" id="admin-users-count" aria-live="polite"></span>
          <div class="admin-pager-buttons">
            <button type="button" class="btn btn-outline btn-sm" id="admin-prev"><i data-icon="chevron-left" data-size="16"></i> Sebelumnya</button>
            <button type="button" class="btn btn-outline btn-sm" id="admin-next">Berikutnya <i data-icon="chevron-right" data-size="16"></i></button>
          </div>
        </div>
      </section>
      <section class="card card-pad admin-section" aria-labelledby="admin-attacks-title">
        <div class="section-head"><h2 id="admin-attacks-title">Log penyerangan (simulasi)</h2><span class="muted" id="admin-attacks-count"></span></div>
        <p class="muted admin-note">Setiap serangan simulasi: penyerang sebenarnya (admin yang meluncurkan dari Security Lab), korban, waktu, status, dan hasil. Identitas penyerang hanya terlihat oleh admin; korban hanya melihat jejak penyerang fiktif.</p>
        <div id="admin-attacks"></div>
      </section>
      <section class="card card-pad admin-section" aria-labelledby="admin-attempts-title">
        <div class="section-head"><h2 id="admin-attempts-title">Percobaan akses terlarang</h2><span class="muted" id="admin-attempts-count"></span></div>
        <p class="muted admin-note">Serangan sungguhan yang ditolak sistem: siapa (akun, jika login), dari mana (IP dan browser), kapan, dan berapa kali. IP bisa disamarkan (VPN/Tor), jadi ini petunjuk, bukan bukti identitas. Hanya admin yang melihat, disimpan 90 hari.</p>
        <div id="admin-attempts"></div>
      </section>
      <section class="card card-pad admin-section" aria-labelledby="admin-audit-title">
        <div class="section-head"><h2 id="admin-audit-title">Log aktivitas keamanan</h2></div>
        <div id="admin-audit"></div>
      </section>""", css=("dashboard", "admin"))

for rel, html in pages.items():
    p = ROOT / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(html)
    print("wrote", rel)
