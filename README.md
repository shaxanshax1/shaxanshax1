# Maktab kompyuterlari uchun ruxsatli o'rnatish nazorati (MVP)

Ushbu loyiha o'quvchi kompyuterlarida ruxsatsiz dastur/o'yin o'rnatishni cheklash uchun **agent + server** modelining ishlaydigan minimal namunasi.

## Nima qiladi?

- Har bir kompyuterda `client_agent.py` ishlaydi.
- Agent kuzatilayotgan papkaga (`pending_installs/`) yangi o'rnatkich (`.exe`, `.msi`, `.bat`, `.cmd`, `.ps1`) tushsa serverdan ruxsat so'raydi.
- Server ruxsat bermaguncha fayl `quarantine/` ga ko'chiriladi.
- Server `ALLOW` yoki `DENY` qarori yuboradi.
- Agent qarorga qarab faylni qaytaradi yoki karantinda qoldiradi.
- Har bir hodisa serverga log qilinadi.

> Eslatma: bu MVP. Real maktab infratuzilmasida kuchli nazorat uchun Windows AppLocker / WDAC / GPO bilan birga ishlatish tavsiya etiladi.

## Tuzilma

- `server.py` — markaziy server, ruxsat so'rovlarini qabul qiladi.
- `client_agent.py` — har bir kompyuter agenti.

## Ishga tushirish

### 1) Serverni ishga tushiring

```bash
python3 server.py --host 0.0.0.0 --port 8080
```

### 2) Agentni kompyuterda ishga tushiring

```bash
python3 client_agent.py --server http://127.0.0.1:8080 --computer LAB-PC-01
```

Agent quyidagi papkalarni yaratadi:

- `pending_installs/` (kuzatiladi)
- `quarantine/` (bloklangan fayllar)

### 3) Qaror berish (o'qituvchi tomoni)

So'rovlar ro'yxati:

```bash
curl http://127.0.0.1:8080/requests
```

Ruxsat berish:

```bash
curl -X POST http://127.0.0.1:8080/decide \
  -H 'Content-Type: application/json' \
  -d '{"request_id":"REQ_ID","decision":"ALLOW","note":"informatika darsi"}'
```

Rad etish:

```bash
curl -X POST http://127.0.0.1:8080/decide \
  -H 'Content-Type: application/json' \
  -d '{"request_id":"REQ_ID","decision":"DENY","note":"ruxsatsiz o\'yin"}'
```

## Ishlab chiqarish uchun tavsiyalar

1. Agentni servis sifatida ishga tushiring (Windows Service / systemd).
2. Aloqani HTTPS + token/JWT bilan himoyalang.
3. Markaziy DB (PostgreSQL) va audit log qo'shing.
4. SIEM/Telegram/Email alert integratsiya qiling.
5. Eng muhim: AppLocker/WDAC bilan ruxsatsiz `.exe` ishga tushishini OS darajasida to'xtating.

