<h1 align="center">Zero Trust SIEM Vault</h1>

<p align="center">
  <b>Kurcalandığını fark eden dijital kasa.</b><br>
  Şifreleri ve anahtarları şifrelenmiş hâlde saklar, her erişimi kaydeder.<br>
  Biri kayıtları değiştirirse, bu kişi veritabanı yöneticisi bile olsa alarm verir.
</p>

<p align="center"><a href="README.md">English</a> · <b>Türkçe</b></p>

<p align="center">
  <a href="https://github.com/ygtknglc/zero-trust-siem-vault/actions/workflows/ci.yml"><img src="https://github.com/ygtknglc/zero-trust-siem-vault/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
</p>

<p align="center"><img src="docs/images/hero-tr.jpg" width="850" alt="Birbirine bağlı dört kayıt; üçüncüsü değiştirilince zincir kopar ve alarm verilir"></p>

## Ne yapar?

<table>
  <tr>
    <td width="33%" valign="top"><img src="docs/images/lock-tr.jpg" alt="Şifre okunamayan bir metne dönüşür"><br><b>Gizli bilgileri kilitler</b><br>Şifreler ve anahtarlar veritabanına ulaşmadan önce şifrelenir. Veritabanını açan kişi yalnızca okunamayan bir metin görür.</td>
    <td width="33%" valign="top"><img src="docs/images/separate-tr.jpg" alt="B şirketi, A şirketinin verisini açamaz"><br><b>Müşterileri ayrı tutar</b><br>Birden çok şirket aynı kasayı kullanabilir ama her biri yalnızca kendi bilgilerini açar.</td>
    <td width="33%" valign="top"><img src="docs/images/watch-tr.jpg" alt="Garip davranış erişimin kesilmesine yol açar"><br><b>İzler ve tepki verir</b><br>Biri anahtarları tahmin etmeye çalışır veya bir anda çok fazla veri indirirse erişimi otomatik kesilir.</td>
  </tr>
</table>

**Adı ne anlama geliyor?** *Zero trust* (sıfır güven), veritabanı yöneticisi dahil kimseye baştan güvenilmemesi demektir. *SIEM* ise olay kayıtlarını okuyup şüpheli olanlara tepki veren güvenlik izleyicisidir.

## Kurcalandığını nasıl fark eder?

Her sayfasında bir önceki sayfanın parmak izi olan bir defter düşünün. Bir sayfayı değiştirir veya koparırsanız parmak izleri tutmaz. Zeki bir saldırgan hepsini yeniden hesaplayabilir. Bu yüzden kasa, parmak izlerinin imzalı kopyalarını veritabanının dışında da saklar. Değişikliği bu kopyalar ele verir.

İsterseniz imzalı kayıtların bir kopyası silinemez depoda da tutulur (`ANCHOR_S3_BUCKET`, S3 Object Lock). Veritabanını ve SIEM'i birlikte ele geçiren biri dosyayı yeniden yazsa bile bu kopyayla uyuşmaz. Bellek içi bir S3 taklidiyle (moto) denendi, gerçek bir S3 hizmetiyle denenmedi.

## Gerçekten işe yarıyor mu?

Proje bunu görmek için kendine saldırır. Tek bir komut 13 kontrol çalıştırır: anahtar tahmin etme, başka şirketin bilgilerine uzanma, toplu indirme ve kayıtları değiştiren dürüst olmayan bir yönetici de bunların içinde. Kayıtlı denemede 13 kontrolün hepsi geçti.

<details>
<summary>Denemenin kaydını izleyin</summary>

![Zero Trust SIEM Vault saldırı denemesi](docs/demo.gif)

Kayıt, projenin eski adı ZeroVault iken alındı.

</details>

Kasa yenilmez değil. Örneğin veritabanını ve izleyiciyi aynı anda ele geçiren biri izini silebilir. En yeni kayıtlar da yaklaşık bir dakikaya kadar korunmasız kalır. Ayrıntılar: [bilinen sınırlar](README.md#known-limitations) (İngilizce).

## Hızlı başlangıç

Docker (Compose ile), Python 3.12 veya üstü ve `make` gerekir.

```bash
make up        # .env yoksa oluşturur; PostgreSQL 16, API ve izleyiciyi başlatır
make simulate  # örnek müşteriler oluşturur ve 13 kontrolü çalıştırır
```

Diğer komutlar:

```bash
make test            # 109 testi çalıştırır
make simulate-short  # aynı 13 kontrolün kısa sürümü
make bench           # 5 milyon satırla hız ölçümü yapar
make down            # her şeyi durdurur ve veritabanını siler
```

> `.env.example` içindeki anahtar ve şifreler yalnızca geliştirme içindir, gerçek kullanımda kullanmayın.

## Teknik ayrıntılar

Sistem AES-256-GCM zarf şifreleme, PostgreSQL satır düzeyi güvenlik, SHA-256 denetim zinciri, Ed25519 imzalar ve `LISTEN/NOTIFY` tabanlı izleme kullanır. Mimari, hız ölçümleri, tehdit modeli ve tasarım kararları [İngilizce README'de](README.md#technical-details).

## Lisans

[MIT](LICENSE)
