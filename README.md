# ot-seg-check

> **Adlandırma:** [`<alan>-<konu>-<tip>`](https://github.com/huseyin-karaoglu/gen-idea-atlas/blob/main/standards/repo-naming.md) standardına uyar.

OT/IT segmentasyonunu **politika-akış** düzeyinde denetler: niyet (izin/ret kuralları) ile gözlenen
akışı karşılaştırır ve üç durumlu rapor üretir — `kanit`, `bilinmiyor`, `uygunsuz`. Bağımlılık yok.

> Kapsam notu: statik analiz yalıtımı **kanıtlamaz**. Bu araç "segmented" hükmü vermez; politikanın
> niyeti ile akışın uyumunu, dosya hash'i ve zaman damgasıyla gösterir. Sızma testi değildir.

**Sıralama:** [gen-idea-atlas](https://github.com/huseyin-karaoglu/gen-idea-atlas) içinde 3. sıra — 79,0/100 (2026-12-16).

## Neden üç durum

Denetimde en tehlikeli cevap "evet yalıtılmış" demektir. Araç üç şeyi ayırır:

| Durum | Anlamı |
|---|---|
| `kanit` | Politika bu akışa izin veriyor **ve** akış gözlenmiş |
| `uygunsuz` | Akış var, politika reddediyor → acil bakılacak |
| `bilinmiyor` | Politika sessiz veya zone envanterde yok → karar verilmemiş |

`bilinmiyor` bir hata değil, **eksik karar**dır; raporda görünür kalır.

## Kullanım

```bash
python3 -m segcheck --policy examples/policy.yaml --observed examples/observed.csv --out out
# kanit 2 · bilinmiyor 2 · uygunsuz 1  → çıkış kodu 1 (uygunsuz varsa)
```

`--fail-on-unknown` ile bilinmiyor durumu da kapıdan düşürülür.

## Girdiler

**policy.yaml** — zone envanteri + izin/ret kuralları:

```yaml
zones:
  - it
  - ot
  - dmz
allow:
  - src: it
    dst: ot
    port: 502
deny:
  - src: ot
    dst: it
    port: "*"
```

**observed.csv** — firewall/switch logundan türetilmiş akış özeti:

```csv
src,dst,port,count,source
ot,it,3389,3,acl-77
```

## Çıktı

- `segmentation-report.md` — tablo + özet + uyarı
- `segmentation-report.json` — makine okunur; politika ve gözlem dosyalarının **sha256** özeti,
  üretim zamanı, bulgular

Hash'ler raporun hangi sürüm üzerine kurulduğunu sabitler; dosya değişirse rapor eşleşmez.

## Sınırlar

- Girdi, firewall/switch yapılandırmasından **türetilmiş akış özetidir**; cihaz sözdizimi ayrıştırıcısı
  yol haritasında (kurulun "tek üretici ile başla" önerisi).
- Politikada `port: "*"` kullanımı bilinçli bir karar olmalı; araç bunu raporda görünür tutar.
- Uygunluk görüşü değildir; ISO/IEC 27001 A.8.22 ve IEC 62443 zone/conduit değerlendirmesi için
  **girdi** üretir.

## Testler

```bash
python3 -m unittest discover -s tests -t . -v   # 6 test
```

## Lisans

MIT. Yazan: **Hüseyin Karaoğlu** — Kritik Altyapı ve Veri Merkezi Yöneticisi · 20+ yıl BT altyapı; 2018'den beri test ve devreye alma.
