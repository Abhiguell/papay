"""Simulation catalogue: what each controlled simulation pretends happened.

Narrative only. Running a simulation changes status records in the lab's
own database; nothing is sent, downloaded, executed, encrypted, deleted or
logged into, and no Papay wallet or transaction is touched. All names use
fictional identifiers and the reserved `.example` domain.
"""
from __future__ import annotations

SCENARIOS: dict[str, dict] = {
    "suspicious_login": {
        "label": "Suspicious Login Simulation",
        "severity": "medium",
        # Text shown to the target in Papay (Indonesian, like the Papay UI).
        "papay": {
            "message": "Aktivitas login tidak biasa terdeteksi pada akun Anda dalam simulasi keamanan terkendali.",
            "what_happened": "Dalam skenario ini, penyerang fiktif mencoba masuk ke akun Anda dari perangkat dan negara yang tidak dikenal pukul 03.12, memakai kata sandi dari daftar kebocoran data (fiktif).",
            "why_alert": "Waktu, lokasi, dan perangkat login tidak cocok dengan pola biasa akun Anda.",
            "red_flags": ["Login di luar jam biasa", "Negara dan perangkat baru", "Kata sandi yang dipakai ulang di layanan lain"],
            "recommended_actions": ["Ganti kata sandi Papay dengan yang unik", "Keluar dari semua perangkat lewat Pengaturan → Keamanan", "Jangan pernah membagikan kode OTP kepada siapa pun"],
        },
        "alert_title": "Login mencurigakan terdeteksi",
        "alert_message": "Unusual sign-in activity was detected on your account during a controlled security simulation.",
        "what_happened": "A fictional attacker signs in to the account from an unfamiliar device and country at 03:12, "
                         "using a password that appeared in a (fictional) breach list.",
        "why_alert": "The sign-in time, location and device did not match the account's normal pattern.",
        "red_flags": ["Sign-in outside normal hours", "New country and device", "Password reused on another service"],
        "recommended_actions": [
            "Change your Papay password and use a unique one",
            "Sign out of all devices from Pengaturan → Keamanan",
            "Never share one-time codes with anyone",
        ],
        "timeline": {
            "running": "Simulated sign-in attempt from device 'Unknown Android' in a new country.",
            "detected": "Detection rule fired: impossible travel and unfamiliar device.",
            "contained": "Simulated session revoked and further sign-ins blocked (status only).",
            "resolved": "Incident closed. The account was never actually accessed.",
        },
    },
    "phishing": {
        "label": "Phishing Attempt Simulation",
        "severity": "medium",
        "papay": {
            "message": "Percobaan phishing yang menargetkan akun Anda terdeteksi dalam simulasi keamanan terkendali.",
            "what_happened": "Dalam skenario ini, email palsu dari 'support@papay-verify.example' meminta Anda 'memverifikasi wallet' di halaman tiruan dalam 24 jam.",
            "why_alert": "Domain pengirim meniru Papay dan tautannya mengarah ke halaman yang bukan milik Papay.",
            "red_flags": ["Domain pengirim mirip Papay", "Tenggat waktu yang mendesak", "Diminta memasukkan kata sandi atau PIN di halaman tautan"],
            "recommended_actions": ["Buka Papay dengan mengetik alamatnya sendiri, jangan lewat tautan email", "Papay tidak pernah meminta kata sandi atau PIN lewat email", "Laporkan pesan mencurigakan ke tim Papay"],
        },
        "alert_title": "Percobaan phishing terdeteksi",
        "alert_message": "A phishing attempt targeting your account was detected during a controlled security simulation.",
        "what_happened": "A fictional email from 'support@papay-verify.example' asks you to 'verify your wallet' "
                         "on a look-alike page within 24 hours.",
        "why_alert": "The sender domain imitates Papay and the link leads to a page that is not papay's.",
        "red_flags": ["Look-alike sender domain", "Urgent deadline", "Request to enter password or PIN on a linked page"],
        "recommended_actions": [
            "Open Papay by typing the address yourself, never through email links",
            "Papay never asks for your password or PIN by email",
            "Report suspicious messages to the Papay team",
        ],
        "timeline": {
            "running": "Simulated phishing email 'Verifikasi wallet Anda' delivered to the scenario inbox.",
            "detected": "Email security flagged the look-alike domain papay-verify.example.",
            "contained": "Simulated link blocked and message quarantined (status only).",
            "resolved": "Incident closed. No credentials were requested or captured.",
        },
    },
    "unusual_transaction": {
        "label": "Unusual Transaction Pattern Simulation",
        "severity": "high",
        "papay": {
            "message": "Pola transaksi tidak biasa terdeteksi dalam simulasi keamanan terkendali. Tidak ada transaksi nyata yang dibuat.",
            "what_happened": "Skenario ini menggambarkan beberapa percobaan transfer fiktif yang cepat ke penerima baru. Percobaan itu hanya berupa teks di Security Lab; wallet Anda tidak dipakai.",
            "why_alert": "Banyak percobaan dalam waktu singkat ke penerima yang belum pernah ada cocok dengan pola pengambilalihan akun.",
            "red_flags": ["Banyak percobaan dalam hitungan menit", "Penerima yang benar-benar baru", "Nominal tepat di bawah batas"],
            "recommended_actions": ["Periksa Riwayat transaksi secara rutin", "Aktifkan notifikasi transaksi", "Hubungi dukungan jika ada transaksi yang tidak Anda lakukan"],
        },
        "alert_title": "Pola transaksi tidak biasa",
        "alert_message": "An unusual transaction pattern was detected during a controlled security simulation. "
                         "No real transaction was made.",
        "what_happened": "The scenario describes several rapid, fictional transfer attempts to a new recipient. "
                         "These attempts exist only as text in the Security Lab; your wallet was not used.",
        "why_alert": "Many attempts in a short time to a never-seen recipient match a common account-takeover pattern.",
        "red_flags": ["Burst of attempts within minutes", "Brand-new recipient", "Amounts just under limits"],
        "recommended_actions": [
            "Review your Riwayat (history) regularly",
            "Turn on transaction notifications",
            "Contact support if you see a transaction you did not make",
        ],
        "timeline": {
            "running": "Scenario generated five fictional transfer attempts (no Papay transaction created).",
            "detected": "Velocity rule fired: 5 attempts in 3 minutes to a new recipient.",
            "contained": "Simulated outgoing transfers paused (status only).",
            "resolved": "Incident closed. The wallet balance and history were never changed.",
        },
    },
    "ransomware": {
        "label": "Ransomware Simulation",
        "severity": "high",
        "papay": {
            "message": "Serangan ransomware pada dokumen Anda terdeteksi dalam simulasi keamanan terkendali. File asli Anda tidak terdampak.",
            "what_happened": "Skenario ini menandai lima dokumen fiktif sebagai 'terenkripsi (simulasi)' dan menampilkan catatan tebusan. Hanya label status yang berubah: tidak ada file di perangkat mana pun yang dibaca, dienkripsi, dipindahkan, atau dihapus.",
            "why_alert": "Banyak dokumen berubah status sekaligus adalah tanda klasik ransomware.",
            "red_flags": ["Banyak dokumen berubah sekaligus", "Catatan tebusan dengan tenggat waktu", "Tekanan untuk segera membayar"],
            "recommended_actions": ["Di dunia nyata, jangan membayar tebusan: tidak ada jaminan file kembali", "Simpan cadangan offline dan uji pemulihannya", "Perbarui perangkat dan aplikasi; hindari lampiran yang tidak dikenal"],
        },
        "alert_title": "Simulasi ransomware",
        "alert_message": "A ransomware attack on your documents was detected during a controlled security simulation. "
                         "Your real files are not affected.",
        "what_happened": "The scenario marks five fictional documents as 'encrypted (simulated)' and shows a ransom note. "
                         "Only status labels change: no file on any device is read, encrypted, moved or deleted.",
        "why_alert": "Many documents changing state at once is a classic ransomware signal.",
        "red_flags": ["Mass change of documents at once", "Ransom note with a deadline", "Pressure to pay quickly"],
        "recommended_actions": [
            "Do not pay ransoms in real life: there is no guarantee files come back",
            "Keep offline backups and test restoring them",
            "Keep devices and apps updated; avoid unknown attachments",
        ],
        "timeline": {
            "running": "Five fictional documents marked 'encrypted (simulated)'. No real file was touched.",
            "detected": "Mass-modification rule fired on the synthetic document set.",
            "contained": "Simulated spread stopped; affected set frozen (status only).",
            "resolved": "Incident closed. Remaining synthetic documents marked recovered.",
        },
        # Five synthetic "affected pages/documents": names and kinds only.
        "affected_items": [
            ("Laporan_Keuangan_Q3.xlsx", "spreadsheet"),
            ("Slip_Gaji_Oktober.pdf", "pdf"),
            ("Kontrak_Sewa_2026.docx", "document"),
            ("Foto_KTP_scan.jpg", "image"),
            ("Catatan_Anggaran_Rumah.txt", "text"),
        ],
        "ransom": {"default": 50_000, "min": 10_000, "max": 1_000_000},
    },
}

TYPES = tuple(SCENARIOS)


def describe(sim_type: str) -> dict:
    s = SCENARIOS[sim_type]
    out = {k: v for k, v in s.items() if k not in ("affected_items", "timeline", "papay")}
    out["id"] = sim_type
    out["has_affected_items"] = "affected_items" in s
    return out


def catalogue() -> list[dict]:
    return [describe(t) for t in TYPES]


# Fictional attacker indicators shown to the victim as training material.
# Deterministic per simulation (same ID -> same indicators). IP addresses come
# only from the documentation ranges reserved by RFC 5737, so they never point
# at a real machine.
_DEVICES = {
    "suspicious_login": ("Android 13 · Chrome Mobile", "Linux · Firefox", "Windows 11 · Edge"),
    "phishing": ("Server email anonim", "VPS sewaan · Postfix", "Layanan email gratis"),
    "unusual_transaction": ("Android 12 · aplikasi tidak resmi", "Emulator Android", "Windows 10 · Chrome"),
    "ransomware": ("Windows Server 2019", "Linux · skrip otomatis", "Windows 10 · PowerShell"),
}
_LOCATIONS = ("Negara fiktif A", "Negara fiktif B", "Lokasi tidak diketahui (VPN)", "Kota fiktif")
_RANGES = ("192.0.2", "198.51.100", "203.0.113")


def attacker_indicators(sim_id: str, sim_type: str) -> dict:
    import hashlib
    h = hashlib.sha256(sim_id.encode()).digest()
    devices = _DEVICES.get(sim_type, _DEVICES["suspicious_login"])
    return {
        "alias": f"ATK-{h[0]:02X}{h[1]:02X}",
        "ip": f"{_RANGES[h[2] % len(_RANGES)]}.{1 + h[3] % 254}",
        "device": devices[h[4] % len(devices)],
        "location": _LOCATIONS[h[5] % len(_LOCATIONS)],
    }
