Bu mesajı Claude Code'a, `akiskan-kripto` klasöründe ilk mesaj olarak yapıştır.

---

Merhaba. Bu klasörde iki kriptografi araştırma projesi var: Akışkan Katmanlı Anahtar
Kurulumu (`fluid/`, v0.4) ve Rhei (`rhei/`, v0.1). Bütün bağlam ve değişmez kurallar
`CLAUDE.md` dosyasında; önce onu baştan sona oku ve kurallarına uy. Türkçe konuş.
Matematiği sen taşı, her teoremin yanında bana kısa ve sezgisel bir özet ver.
Seçenek gerektiğinde çoktan seçmeli sor.

## 0. Durumu doğrula (hiçbir şeyi değiştirmeden)

Aşağıdakileri çalıştır ve sonuçları bana kısa bir tabloyla raporla:

```sh
python3 -I fluid/check/mlkem_acvp.py fluid/check/acvp fluid/proto   # beklenen: TOPLAM 240/240
cd fluid/proto && python3 test_scenarios.py && cd ../..             # beklenen: 15 GEÇTİ
cd rhei && python3 test_rhei.py && cd ..                            # beklenen: TÜM SINAMALAR GEÇTİ
python3 fluid/check/lean_mirror.py                                  # beklenen: 754000 durumda doğru
```

Bir şey beklenenden farklıysa dur ve bana söyle; düzeltmeye geçmeden önce nedenini
açıkla.

## 1. Lean'i derle (en yüksek öncelik)

1. Lean 4 kurulu değilse elan ile kur: `elan default stable`.
2. `cd fluid/lean && lean Fluid.lean` çalıştır. Hata varsa düzelt, ama teoremlerin
   ifadelerini değiştirmeden; yalnızca taktikler değişebilir. İfade değişmesi
   gerekiyorsa önce bana sor.
3. Dosyanın sonundaki `#print axioms` satırlarını etkinleştir. `sorryAx` görünmediğini
   doğrula.
4. Başarılı olursa iki dildeki belgenin Lean bölümünde "derlenmedi" ifadesini,
   kullanılan Lean sürümüyle birlikte "derlendi" olarak güncelle ve iki belgeyi de
   yeniden derle.

## 2. ML-KEM çapraz sınaması

```sh
cd fluid/proto && python3.11 interop_kyberpy.py
```

Her satırda 25/25 bekleniyor. Uyuşmazlık çıkarsa, iki uygulamadan hangisinin hatalı
olduğunu NIST vektörleriyle ayırt et.

## 3. Rhei'yi sağlamlaştır

Her adımda önce sınama yaz, sonra belgeyi güncelle:

1. **Gerçek bileşenler.** Bu makinede paket kurulabiliyor. `liboqs-python` (ya da
   eşdeğeri) ile FrodoKEM, HQC, Classic McEliece ve sntrup761'i gerçek bileşen olarak
   bağla. Her biri için resmî ya da referans test vektörleriyle doğrulama yap. Hangi
   vektör kaynağını kullandığını belgeye yaz. Kurulum başarısız olursa bana söyle;
   etrafından dolaşma.
2. **Seçilmiş şifreli metin (CCA) varyantı.** Fujisaki–Okamoto tarzı bir dönüşüm ve
   kanıtı. Kanıtı yazmadan önce tasarımı bana kısaca anlat.
3. **İngilizce sürüm.** `rhei_v0_2_en.tex`, Türkçe sürümle birebir aynı içerikle.
4. **Literatür taraması.** Rhei'nin yenilik iddiasını (öğrenen eşik + ağ davranışı
   değişmezliği + τ_k) ciddi bir taramayla sına. Her kaynağı web'de doğrula. Yeni
   olmadığı ortaya çıkan bir parça varsa iddiayı belgede daralt ve bana açıkça söyle.

## 4. Sonraki adımlar (önce bana sor)

Aşağıdakilere başlamadan önce hangisiyle devam edeceğimizi çoktan seçmeli sor:

- Fluid protokolünün Tamarin ya da ProVerif ile biçimsel modeli.
- Sabit zamanlı Rust uygulaması (liboqs ya da pqcrypto ile).
- "Kaydet-sonra-kır" bilgi-kuramsal modeli: kayıt bütçesi ve ailelerin zamanla
  kırılması altında kalıcı anahtar kapasitesi.
- Çift halkalı çekirdek: tek bir sırrı cebiri zıt iki halkada kodlayan problem.
- İngilizce belgeleri IACR ePrint'e gönderilecek biçime getirmek.

## Çalışma biçimi

- Her büyük adımdan sonra kısa bir ilerleme notu ver: ne yapıldı, ne bulundu, ne
  kaldı.
- Bulduğun her hatayı `CLAUDE.md`'deki "Düzeltmeler" listesine ve ilgili belgenin
  sürüm notlarına ekle.
- İş bitince `CLAUDE.md`'yi güncel durumla yeniden yaz.
- Commit atmadan önce bana sor. Git deposu yoksa `git init` yapıp ilk commit için
  onayımı iste.
