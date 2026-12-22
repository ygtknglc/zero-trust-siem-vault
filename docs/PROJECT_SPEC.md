# PROJECT_SPEC — Zero-Trust Veri Kasası & Aktif Tehdit Tespit Motoru

> **Kod adı:** `zero-trust-siem-vault`
> **Sürüm:** v2 (revize spec — teknik hatalar düzeltildi, anchoring + threat model eklendi)
> **Son Durum:** ✅ **v1.0.0 — Tüm fazlar (F1–F8) tamamlandı, doğrulandı ve belgelendi.**
> **Sahibi:** Yiğit Kangalcı
> **Amaç:** GitHub portföyünde ileri düzey PostgreSQL mühendisliği + uygulamalı siber güvenlik (defansif ağırlıklı) yetkinliğini kanıtlayan, uçtan uca çalışan, test edilmiş bir sistem.

---

## 0. Claude Code için çalışma talimatları

Bu dosya projenin tek doğruluk kaynağıdır. Uygularken:

1. **Fazlara sadık kal (bkz. §12).** Bir fazın kabul kriterleri sağlanmadan sonrakine geçme.
2. **Önce test, sonra kod.** Her fazın testleri o fazın içinde yazılır ve geçer.
3. **Spec ile çelişen bir durum görürsen dur ve sor**; sessizce farklı bir şey uygulama.
4. Bu spec'te "YAPMA" denen şeyleri (bkz. §13) "iyileştirme" diye ekleme.
5. Her faz sonunda `README.md`'deki ilgili bölümü güncelle.

---

## 1. Vizyon ve üç katman

| Katman | Ne yapar | Kanıtladığı yetkinlik |
|---|---|---|
| **Zero-Trust Veri Kasası** | Hassas veriyi uygulama katmanında AES-256-GCM ile şifreler; çok kiracılı, RLS ile izole | Uygulamalı kriptografi, RLS, RBAC |
| **Kurcalamaya Karşı Korumalı Denetim Günlüğü** | Her olay, kiracı başına SHA-256 hash zincirine bağlanır; zincir başı dışarıya imzalı olarak sabitlenir (anchoring) | PL/pgSQL, eşzamanlılık, bütünlük kriptografisi |
| **Aktif SIEM** | Window function'larla anomali tespiti, otomatik savunma aksiyonu | Analitik SQL, indeksleme, olay güdümlü mimari |

---

## 2. Threat Model (STRIDE özeti)

### 2.1 Korunan varlıklar
- Kiracı sırları (`vault_secrets` düz metni)
- Denetim günlüğünün bütünlüğü ve eksiksizliği
- Kiracı izolasyonu

### 2.2 Saldırgan profilleri
| # | Saldırgan | Yetenek | Sistem ne yapar |
|---|---|---|---|
| A1 | Dış saldırgan | Geçersiz/çalıntı API anahtarı dener | Brute-force tespiti → IP bloğu |
| A2 | Kötü niyetli kiracı kullanıcısı | Geçerli anahtar, başka kiracının kaynağını dener | RLS engeller + uygulama katmanı `POLICY_VIOLATION` loglar |
| A3 | Ele geçirilmiş anahtar | Geçerli anahtarla toplu veri çeker | Exfiltration tespiti → anahtar iptali |
| A4 | Rogue DBA / superuser | DB'ye tam erişim; satır silebilir, değiştirebilir, trigger kapatabilir, zinciri yeniden hesaplayabilir | Düz metni **göremez** (anahtar DB dışında); kurcalamayı **engelleyemez ama tespit eder** (dış anchor + imza) |

### 2.3 Kapsam dışı (açıkça)
- Uygulama sunucusunun (`api`) ele geçirilmesi (bu durumda hem `VAULT_KEK_*` hem de `AUDIT_ROW_SIGNING_KEY` saldırganın eline geçeceği için düz metin görülebilir ve yeni sahte denetim satırları geçerli biçimde imzalanabilir)
- Anchor deposu (`siem` / `ANCHOR_SIGNING_KEY` + `anchors` volume'u) ile DB'nin **aynı anda** ele geçirilmesi (ör. DBA `chain_anchors` tuzak telini silerken aynı anda dış `anchors.jsonl` dosyasını da silerse/yeniden imzalarsa)
- Ağ katmanı DDoS, TLS sonlandırma (README'de not düşülür)
- Gerçek KMS/HSM entegrasyonu (yerel KEK ile simüle edilir; arayüz KMS'e geçişe hazır tasarlanır)

> Bu bölüm `docs/threat_model.md` olarak da yazılacak ve README'den linklenecek.

---

## 3. Teknoloji yığını

- **PostgreSQL 16+**: `pgcrypto`, declarative partitioning, RLS, PL/pgSQL, `LISTEN/NOTIFY`
- **Python 3.11+**: FastAPI, Psycopg 3 (async + `psycopg_pool`), Pydantic v2, `cryptography`
- **Altyapı**: Docker, Docker Compose, Pytest, GitHub Actions
- **ORM YOK.** Tüm SQL elle yazılır ve parametrelidir (veritabanı yetkinliğini göstermek için bilinçli tercih).

---

## 4. Klasör yapısı

```text
zero-trust-siem-vault/
├── docker-compose.yml
├── .env.example
├── Makefile                          # make up / test / simulate / bench
├── README.md
├── .github/workflows/ci.yml
├── docs/
│   ├── architecture_and_eer.md       # Mermaid EER + veri akışı + sıralı diyagramlar
│   ├── threat_model.md
│   └── detection_rules.md            # Her kural: mantık, eşik, MITRE/OWASP eşlemesi, false positive notları
├── database/
│   ├── init/
│   │   ├── 01_roles_and_extensions.sql
│   │   ├── 02_schema_and_partitions.sql
│   │   ├── 03_rls_policies.sql
│   │   ├── 04_hash_chain_triggers.sql
│   │   ├── 05_grants.sql
│   │   └── 06_seed_detection_rules.sql
│   └── benchmarks/
│       ├── generate_synthetic_logs.sql
│       ├── run_explain_analyze.sql
│       └── results/                  # Gerçek EXPLAIN (ANALYZE, BUFFERS) çıktıları (.txt)
├── backend/
│   ├── Dockerfile
│   ├── requirements.txt
│   └── app/
│       ├── main.py
│       ├── core/
│       │   ├── config.py
│       │   ├── db.py                 # pool + tenant_transaction() context manager
│       │   ├── crypto.py             # Envelope encryption (DEK/KEK, AAD)
│       │   ├── security.py           # API key hash/verify, auth dependency
│       │   └── audit.py              # Uygulama katmanı audit yazımı (READ dahil)
│       ├── api/
│       │   ├── schemas.py
│       │   ├── auth.py
│       │   └── vault.py
│       └── siem/
│           ├── worker.py             # LISTEN/NOTIFY + periyodik tarama döngüsü
│           ├── rules.py              # Kural motoru
│           ├── queries.py            # Tespit SQL'leri
│           ├── verifier.py           # Hash-chain doğrulayıcı
│           ├── anchor.py             # Zincir başını imzalayıp dışarı yazan modül
│           └── response.py           # Active response
├── anchors/                          # Ayrı volume; append-only JSONL (DB'den bağımsız)
├── simulator/
│   └── attack_scenarios.py
└── tests/
    ├── conftest.py
    ├── test_rls_isolation.py
    ├── test_crypto.py
    ├── test_hash_chain.py
    ├── test_hash_chain_concurrency.py
    ├── test_anchoring.py
    └── test_siem_detections.py
```

---

## 5. Veritabanı tasarımı

### 5.1 Roller (`01_roles_and_extensions.sql`)

| Rol | LOGIN | Amaç |
|---|---|---|
| `vault_owner` | ❌ | Tüm tabloların ve SECURITY DEFINER fonksiyonların **sahibi**. Uygulama asla bu rolle bağlanmaz. |
| `vault_app_role` | ✅ | API servisi |
| `siem_worker_role` | ✅ | SIEM worker |
| `auditor_ro_role` | ✅ | Salt okunur denetçi (opsiyonel, README demosu için) |
| `vault_kms_role` | ✅ | KEK rotasyon aracı (tüm kiracılarda yalnızca DEK sarma kolonlarını okur/günceller; şifreli veriye ve düz metne erişmez) |

> **Kritik:** Tablo sahibi RLS'yi atlar. Bu yüzden uygulama rolleri hiçbir tablonun sahibi olmaz ve tüm RLS'li tablolarda `FORCE ROW LEVEL SECURITY` açıktır.

Extension: `pgcrypto`.

### 5.2 Tablolar (`02_schema_and_partitions.sql`)

Tüm PK'ler `uuid` (`gen_random_uuid()`), zamanlar `timestamptz`.

**`organizations`**
- `tenant_id uuid PK`, `name text UNIQUE NOT NULL`
- `exfil_threshold_per_min int NOT NULL DEFAULT 50`
- `authfail_threshold int NOT NULL DEFAULT 10`
- `created_at timestamptz`

**`users`**
- `user_id uuid PK`, `tenant_id uuid FK NOT NULL`, `email citext/text NOT NULL`
- `role text CHECK (role IN ('tenant_admin','developer','auditor'))`
- `is_revoked boolean NOT NULL DEFAULT false`, `revoked_at`, `revoked_reason text`
- `UNIQUE (tenant_id, email)`

**`api_keys`**
- `key_id uuid PK`, `tenant_id`, `user_id FK`
- `key_prefix text UNIQUE NOT NULL` (ilk 8 karakter, lookup için)
- `key_hash text NOT NULL` (tam anahtarın SHA-256'sı — anahtarlar yüksek entropili olduğu için bcrypt gereksiz; README'de gerekçelendir)
- `is_revoked boolean DEFAULT false`, `revoked_at`, `revoked_reason`, `last_used_at`, `created_at`

**`vault_secrets`**
- `secret_id uuid PK`, `tenant_id NOT NULL`, `secret_name text NOT NULL`
- `ciphertext bytea NOT NULL`, `iv_nonce bytea NOT NULL` (12 byte), `auth_tag bytea NOT NULL` (16 byte)
- `wrapped_dek bytea NOT NULL`, `dek_nonce bytea NOT NULL`, `key_version int NOT NULL`
- `created_by uuid FK users`, `created_at`, `updated_at`
- `UNIQUE (tenant_id, secret_name)`

**`audit_logs`** — `PARTITION BY RANGE (created_at)`
- `log_id bigint GENERATED ALWAYS AS IDENTITY`
- `chain_id uuid NOT NULL` — kiracı ID'si; kiracısız olaylar için sabit `SYSTEM_CHAIN_ID = '00000000-0000-0000-0000-000000000000'`
- `tenant_id uuid NULL` — `AUTH_FAIL` gibi olaylarda kiracı bilinmeyebilir
- `chain_seq bigint NOT NULL` — zincir içi sıra numarası (trigger atar)
- `actor_id uuid NULL`, `api_key_id uuid NULL`
- `action_type text CHECK (IN ('READ','WRITE','DELETE','AUTH_FAIL','POLICY_VIOLATION','ADMIN'))`
- `target_resource text`, `ip_address inet NOT NULL`, `user_agent text`
- `request_id uuid` (korelasyon için)
- `app_sig bytea` (API katmanının `AUDIT_ROW_SIGNING_KEY` Ed25519 özel anahtarıyla satır alanları ve `signed_at` üzerinden ürettiği gerçeklik imzası; `created_at` ile fark 5 saniyeyi aşarsa satır sahte sayılır)
- `prev_hash bytea NOT NULL`, `curr_hash bytea NOT NULL`
- `created_at timestamptz NOT NULL DEFAULT clock_timestamp()`
- `PRIMARY KEY (log_id, created_at)` (partition key PK'de olmak zorunda)
- `UNIQUE (chain_id, chain_seq, created_at)` — yerine aşağıdaki `chain_head` mekanizması tekilliği garanti eder; index (§5.6) yeterli.

**`chain_head`** — zincir başı (eşzamanlılık kilidi)
- `chain_id uuid PK`, `last_seq bigint NOT NULL`, `last_hash bytea NOT NULL`, `updated_at`
- Uygulama rollerinin **hiçbir yetkisi yok**; yalnızca SECURITY DEFINER trigger fonksiyonu erişir.

**`chain_anchors`** — DB içi anchor kaydı (asıl doğruluk kaynağı dış dosyadır; bu tablo kolaylık içindir)
- `anchor_id`, `chain_id`, `chain_seq`, `curr_hash`, `signature bytea`, `anchored_at`

**`detection_rules`**
- `rule_id text PK` (ör. `EXFIL_BURST`), `enabled bool`, `severity`, `window_seconds int`, `threshold int`, `params jsonb`, `mitre_id text`, `description text`

**`security_alerts`**
- `alert_id uuid PK`, `rule_id FK`, `tenant_id NULL`, `severity text CHECK (IN ('LOW','MEDIUM','HIGH','CRITICAL'))`
- `actor_id`, `ip_address inet`, `evidence jsonb` (ilgili log_id'ler, sayılar, zaman aralığı)
- `action_taken text` (ör. `API_KEY_REVOKED`, `IP_BLOCKED`, `NONE`)
- `dedup_key text UNIQUE` — aynı olay için tekrar tekrar alarm üretmeyi önler (ör. `rule|actor|window_bucket`)
- `status text DEFAULT 'OPEN'`, `created_at`

**`blocked_ips`**
- `ip_address inet PK`, `reason`, `blocked_until timestamptz`, `created_by_alert uuid FK`

### 5.3 Partitioning
- `audit_logs` **aylık** range partition.
- `create_audit_partitions(months_ahead int)` fonksiyonu: mevcut ay + N ay ileri için partition yaratır (idempotent).
- Bir `audit_logs_default` partition'ı (beklenmeyen tarih için güvenlik ağı; SIEM burada satır görürse `LOW` alarm).
- Init sırasında: geçmiş 3 ay + gelecek 3 ay.

### 5.4 RLS (`03_rls_policies.sql`)

RLS + `FORCE` açık: `vault_secrets`, `audit_logs`, `users`, `api_keys`.

Kiracı bağlamı:
```sql
-- Yardımcı: atanmamışsa NULL döner → politika hiçbir satırı eşleştirmez (default deny)
CREATE FUNCTION app_current_tenant() RETURNS uuid
LANGUAGE sql STABLE AS $$
  SELECT nullif(current_setting('app.current_tenant_id', true), '')::uuid
$$;
```

Politikalar:
- `vault_app_role` → `USING (tenant_id = app_current_tenant()) WITH CHECK (tenant_id = app_current_tenant())`
- `audit_logs` için `vault_app_role`: SELECT kendi kiracısı; INSERT **kolon bazlı** (`tenant_id, actor_id, api_key_id, action_type, target_resource, ip_address, user_agent, request_id, app_sig`) ve RLS `WITH CHECK` kendi kiracısını zorlar (`created_at`, `log_id`, `chain_id`, `chain_seq`, `prev_hash`, `curr_hash` kolonlarına uygulama yazamaz).
- `siem_worker_role` → `audit_logs`, `users`, `api_keys` üzerinde `USING (true)` SELECT politikası (tüm kiracıları görmesi gerekir). `BYPASSRLS` **verilmez**; erişim açık politika ile tanımlanır (denetlenebilirlik).
- `vault_secrets` üzerinde `siem_worker_role` için **hiç politika yok** → SIEM şifreli veriyi bile göremez.

### 5.5 Yetkiler (`05_grants.sql`) — en az yetki

| Rol | Tablo | Yetki |
|---|---|---|
| `vault_app_role` | `vault_secrets` | SELECT, INSERT, UPDATE, DELETE |
| | `users`, `api_keys`, `organizations` | SELECT (+ admin endpoint'leri için gerekli minimum INSERT) |
| | `audit_logs` | SELECT + **kolon bazlı** `INSERT (tenant_id, actor_id, api_key_id, action_type, target_resource, ip_address, user_agent, request_id, app_sig)` — UPDATE/DELETE/TRUNCATE **YOK** |
| | `blocked_ips` | SELECT |
| | `lookup_api_key()`, `log_auth_failure()`, `secret_exists()` | EXECUTE |
| `siem_worker_role` | `audit_logs`, `chain_anchors` | SELECT (+ `chain_anchors` INSERT) |
| | `security_alerts` | SELECT, INSERT, UPDATE |
| | `api_keys`, `users` | SELECT + **kolon bazlı** `UPDATE (is_revoked, revoked_at, revoked_reason)` |
| | `blocked_ips` | INSERT, UPDATE |
| | `detection_rules` | SELECT |
| `auditor_ro_role` | `audit_logs`, `security_alerts`, `chain_anchors` | SELECT (RLS ile kendi kiracısı) |
| `vault_kms_role` | `vault_secrets` | **kolon bazlı** `SELECT (secret_id, tenant_id, wrapped_dek, dek_nonce, key_version)` + **kolon bazlı** `UPDATE (wrapped_dek, dek_nonce, key_version)` |

`REVOKE ALL ON SCHEMA public FROM PUBLIC;` ile başla.

Test: `vault_app_role` ile `UPDATE audit_logs` / `DELETE FROM audit_logs` → `permission denied` almalı.

### 5.6 İndeksler
- `BRIN (created_at)` — `audit_logs` (zaman aralığı taramaları)
- `B-Tree (tenant_id, ip_address, created_at)` — brute-force / IP korelasyonu
- `B-Tree (tenant_id, actor_id, action_type, created_at)` — exfiltration
- `B-Tree (chain_id, chain_seq)` — doğrulayıcının sıralı okuması
- `B-Tree (ip_address, created_at) WHERE action_type = 'AUTH_FAIL'` — **partial index** (kiracısız brute-force için)

---

## 6. Hash zinciri (`04_hash_chain_triggers.sql`)

### 6.1 Tasarım kararları
1. **Kiracı başına ayrı zincir** (`chain_id`). Sebepler: RLS altında başka kiracının son satırı görünmez; kiracı başına bağımsız doğrulama; tek global darboğaz olmaz.
2. **Eşzamanlılık:** "son satırı SELECT et" yaklaşımı **kullanılmaz** (iki eşzamanlı insert aynı `prev_hash`'i okur → zincir çatallanır). Bunun yerine `chain_head` satırı `SELECT ... FOR UPDATE` ile kilitlenir; aynı zincire yazımlar serileşir, farklı zincirler paralel kalır.
3. Trigger fonksiyonu `SECURITY DEFINER`, sahibi `vault_owner`, `SET search_path = pg_catalog, public` ile sabitlenir (search_path hijack önlemi).

### 6.2 Kanonik serileştirme
Ayraç çakışmasını (`user_agent` veya `target_resource` içinde `|` bulunması) tamamen engellemek için her alan **UTF-8 byte uzunluk ön ekiyle** kodlanır:
- `NULL` → `-`
- `NOT NULL` → `<octet_length>:<değer>` (ör. boş string `0:`, tire karakteri `1:-`)
- Zaman damgası **UTC, mikrosaniye, sabit ISO-8601** formatında (`YYYY-MM-DD"T"HH24:MI:SS.US"Z"`).

Kodlanmış 13 token sabit sırayla `|` ile birleştirilir (`app_sig` de zincire dahildir, sonradan değiştirilemez):

```
enc(chain_id) | enc(chain_seq) | enc(tenant_id) | enc(actor_id) | enc(api_key_id) | enc(action_type) |
enc(target_resource) | enc(host(ip_address)) | enc(user_agent) | enc(request_id) |
enc(to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')) | enc(encode(prev_hash,'hex')) |
enc(encode(app_sig,'hex'))
```

`curr_hash = extensions.digest(convert_to(<yukarıdaki metin>, 'UTF8'), 'sha256')`

> Python karşılığı (`backend/app/siem/chain_hash.py`) ve doğrulayıcı **birebir aynı** serileştirmeyi uygular. Bunun için `test_hash_chain.py` içinde "DB'nin hesapladığı hash == Python'un hesapladığı hash" ve `|` çakışma testleri zorunludur.

### 6.3 Genesis
Zincir ilk kez görüldüğünde `chain_head` satırı oluşturulur:
`last_seq = 0`, `last_hash = extensions.digest('GENESIS|' || chain_id::text, 'sha256')`

### 6.4 Trigger akışı (`BEFORE INSERT ON audit_logs FOR EACH ROW`)
> **Partition kuralı:** PostgreSQL `BEFORE FOR EACH ROW` trigger'ının satırın hedef partition'ını değiştirmesine izin vermez; ay geçişinde hata vermemek için trigger `NEW.created_at`'i **değiştirmez** (`vault_app_role`'ün `created_at` INSERT yetkisi olmadığı için değer `DEFAULT clock_timestamp()`'tan gelir). `chain_id`, `chain_seq`, `prev_hash` ve `curr_hash` ise kim ne gönderirse göndersin trigger tarafından ezilir.

```
1. NEW.chain_id := coalesce(NEW.tenant_id, SYSTEM_CHAIN_ID)
2. INSERT INTO chain_head ... ON CONFLICT DO NOTHING   (genesis)
3. SELECT last_seq, last_hash FROM chain_head WHERE chain_id = NEW.chain_id FOR UPDATE
4. NEW.chain_seq := last_seq + 1
   NEW.prev_hash := last_hash
   NEW.curr_hash := extensions.digest(kanonik_metin, 'sha256')
5. UPDATE chain_head SET last_seq = NEW.chain_seq, last_hash = NEW.curr_hash
6. RETURN NEW
```

Ek olarak `AFTER INSERT ... FOR EACH STATEMENT` trigger'ı → `pg_notify('audit_events', '')` (SIEM'i uyandırır).

### 6.5 Yazım mekanizması ve SECURITY DEFINER yardımcılar
- **Kiracılı olaylar (`READ`, `WRITE`, `DELETE`, `POLICY_VIOLATION`, `ADMIN`):** Ayrı bir `append_audit_log()` fonksiyonu kullanılmaz; `vault_app_role` doğrudan kolon bazlı `INSERT` yapar ve `audit_logs` üzerindeki RLS `WITH CHECK (tenant_id = app_current_tenant())` politikası kiracı sahteciliğini veritabanı düzeyinde engeller.
- `log_auth_failure(ip, user_agent, attempted_key_prefix, request_id)` — `SECURITY DEFINER`; kiracı bağlamı olmadan çağrılabilir; `tenant_id = NULL` → `SYSTEM_CHAIN_ID` zinciri (`vault_owner`'ın `audit_logs` INSERT politikası yalnızca `tenant_id IS NULL AND action_type = 'AUTH_FAIL'` satırlarına izin verir).
- `secret_exists(secret_id)` — `SECURITY DEFINER`; `GET/PUT/DELETE /v1/secrets/{id}` `0` satır etkilediğinde ID'nin başka bir kiracıda var olup olmadığını kontrol ederek BOLA (`POLICY_VIOLATION`) tespitini sağlar.

### 6.6 Neden zincir tek başına yetmez → Anchoring
Superuser şunları yapabilir: satır silip sonraki tüm hash'leri **yeniden hesaplamak**, trigger'ı kapatmak, zincirin **sonunu** kesmek. Zincir kendi içinde tutarlı göründüğü için salt-DB doğrulaması bunları yakalayamaz.

**Çözüm — dış anchoring (`siem/anchor.py`):**
- Her `ANCHOR_INTERVAL_SECONDS` (varsayılan 60 sn) `audit_logs`'tan her zincir için son commit edilmiş `(chain_id, chain_seq, curr_hash)` (`SELECT DISTINCT ON (chain_id)`) alınır; son anchor'dan beri ilerlememiş zincirler atlanır.
- Anchor kaydı `{anchored_at, chain_id, chain_seq, curr_hash_hex, prev_anchor_hash}` kanonik JSON'u üzerinden, **yalnızca `siem` servisinde bulunan** Ed25519 özel anahtarıyla (`ANCHOR_SIGNING_KEY`, DB ve `api` servisinde asla bulunmaz) imzalanır.
- `prev_anchor_hash`, dosyadaki bir önceki anchor satırının SHA-256 özetidir (ilk satırda sabit genesis özeti); böylece `anchors.jsonl` içinden aradan/baştan satır silinmesi de tespit edilir.
- `anchors/anchors.jsonl` dosyasına **append-only** (`'a'` modu + `flush` + `os.fsync`) yazılır (yalnızca `siem` konteynerinin mount ettiği ayrı `anchors` Docker volume'u; `db` ve `api` bu volume'u mount etmez). Kopyası kolaylık için `chain_anchors` tablosuna da yazılır, ancak doğrulayıcı **yalnızca dış dosyayı** doğruluk kaynağı kabul eder.
- İsteğe bağlı genişletme (stretch): MinIO + S3 Object Lock.

**Doğrulayıcı (`siem/verifier.py`, `siem_worker_role` + `ANCHOR_PUBLIC_KEY` + `AUDIT_ROW_PUBLIC_KEY`) şunları kontrol eder:**
1. Her zincirde `chain_seq` 1'den başlayıp boşluksuz artıyor mu → **silme / ekleme tespiti** (ilk boşluğun seq'i raporlanır)
2. Her satırın `prev_hash`'i bir önceki satırın `curr_hash`'ine eşit mi → **zincir kopukluğu**
3. Her satırın `curr_hash`'i (`SELECT host(ip_address)` ham metni ve `app_sig` ile) yeniden hesaplanınca tutuyor mu → **alan değişikliği** (değişen `log_id` raporlanır)
4. Dış anchor dosyasındaki her imzalı `(seq, hash)` DB'deki ilgili satırla eşleşiyor mu → **zincirin yeniden hesaplanması** tespiti
5. DB'deki son `seq` < son anchor'daki `seq` mi → **sondan kesme (truncation)** tespiti
6. Anchor Ed25519 imzaları, `prev_anchor_hash` satır zinciri ve **dosya kesme/silme tuzak telleri** geçerli mi → `ANCHOR_FILE_TAMPER`, DB `chain_anchors` kopyası dosyadan ilerideyse `ANCHOR_FILE_TRUNCATED`, dosya yok/boş ama `audit_logs`'ta `ANCHOR_INTERVAL_SECONDS`'tan eski satır varsa `ANCHOR_FILE_MISSING`
7. `trg_audit_logs_hash_chain` tetikleyicisi `pg_trigger` üzerinde ana tablo ve tüm partition'larda etkin mi (`tgenabled`) → **kalıcı trigger kapatılması / silinmesi** (Not: oturum bazlı `SET session_replication_role = replica` katalogdaki `tgenabled` değerini değiştirmez; bunu 8. kontrol yakalar)
8. Her satırın `app_sig` Ed25519 imzası (`AUDIT_ROW_SIGNING_KEY` yalnızca `api` servisindedir) `AUDIT_ROW_PUBLIC_KEY` ile doğrulanıyor mu → **`replica` modunda trigger atlanarak zincir sonuna eklenen sahte satırların (`FORGED_ROW`) tespiti**

Her ihlal → `security_alerts` tablosuna `CRITICAL` alarm (`rule_id = 'CHAIN_INTEGRITY'`, `dedup_key = chain|tür|seq`, SYSTEM zinciri ve global ihlallerde `tenant_id = NULL`), `evidence` içinde: `chain_id`, ihlal türü, ilk bozuk `log_id`/`chain_seq`, beklenen vs bulunan hash.

**Artımlı vs Tam (`--full`) doğrulama garantileri:**
- **Artımlı doğrulama (`VERIFY_INTERVAL_SECONDS`, varsayılan 30 sn):** Başlangıç noktası DB checkpoint'i değil, dış dosyadaki **son doğrulanmış anchor** kaydıdır. Son anchor'daki hash eşleşmesini, sondan kesmeyi, zincirin yeniden hesaplanmasını ve son anchor'dan *sonra* eklenen yeni satırları hızlıca doğrular; ancak son anchor'dan **önceki** eski bir satırda zincir yeniden hesaplanmadan yapılan tek kolonluk değişikliği taramaz.
- **Periyodik tam doğrulama (`FULL_VERIFY_INTERVAL_SECONDS`, varsayılan 300 sn / `--full`):** Genesis'ten (`seq = 1`) son satıra kadar tüm geçmiş satırları tarayarak anchor öncesi tekil kolon değişikliklerini de kesin olarak yakalar.

---

## 7. Uygulama katmanı

### 7.1 Tenant transaction (`core/db.py`)
```python
@asynccontextmanager
async def tenant_transaction(tenant_id: UUID):
    async with pool.connection() as conn:
        async with conn.transaction():
            await conn.execute("SELECT set_config('app.current_tenant_id', %s, true)", (str(tenant_id),))
            yield conn
```
- `set_config(..., true)` = `SET LOCAL` eşdeğeri, **parametreli** (SQL injection imkânsız). `SET LOCAL ... = '{x}'` şeklinde string birleştirme **yasak**.
- Transaction biterken bağlam otomatik silinir → pool'da bağlantılar arası sızıntı olmaz. Test: aynı bağlantı yeniden kullanıldığında bağlamın boş olduğunu doğrula.

### 7.2 Envelope encryption (`core/crypto.py`)
- **KEK** (Key Encryption Key): 32 byte, `.env`'den (`VAULT_KEK_V1`, `VAULT_KEK_V2`...); DB'de **asla** saklanmaz.
- Her sır için rastgele 32 byte **DEK** üretilir.
- Veri: `AESGCM(DEK).encrypt(nonce, plaintext, data_aad)` → `ciphertext` + 16 byte `auth_tag` (ayrı kolonlara ayrılır)
- DEK: `AESGCM(KEK_vN).encrypt(dek_nonce, DEK, wrap_aad)` → `wrapped_dek`
- **Veri AAD'si = `tenant_id || secret_id`** (32 byte sabit binary UUID), **DEK sarma AAD'si = `tenant_id || secret_id || uint32_be(kek_version)`** (36 byte sabit binary) → DBA şifreli veriyi veya sarılı DEK'i başka satıra/kiracıya kopyalarsa çözme `InvalidTag` ile başarısız olur; `kek_version` veri AAD'sinde olmadığı için KEK rotasyonu `ciphertext`'e dokunmadan yalnızca DEK'i yeniden sarar.
- `rotate_kek(old_version, new_version)`: `vault_kms_role` ile batch'ler halinde yalnızca `wrapped_dek`, `dek_nonce` ve `key_version` kolonlarını günceller, veriyi yeniden şifrelemez (envelope'un asıl avantajı — README'de göster).
- `KeyProvider` arayüzü: `LocalKeyProvider` uygulanır; ileride `KmsKeyProvider` eklenebilecek şekilde.

### 7.3 Kimlik doğrulama
- Header: `X-API-Key: zt_<prefix8>_<secret>`
- `key_prefix` ile lookup → `hmac.compare_digest(sha256(key), key_hash)`
- Sırasıyla kontroller: IP `blocked_ips`'te mi → anahtar var mı → `is_revoked` → kullanıcı `is_revoked`
- Başarısızlık → `log_auth_failure()` + `401` (hata mesajı nedeni **açıklamaz**)

### 7.4 API endpoint'leri
| Metot | Yol | Rol | Audit |
|---|---|---|---|
| POST | `/v1/secrets` | tenant_admin, developer | WRITE |
| GET | `/v1/secrets/{id}` | tümü (auditor hariç) | READ |
| GET | `/v1/secrets?limit=&offset=` | tümü (auditor hariç) | yalnızca ad ve meta veri döner; READ yazılmaz (değer `/v1/secrets/{id}` ile okunur) |
| PUT | `/v1/secrets/{id}` | tenant_admin, developer | WRITE |
| DELETE | `/v1/secrets/{id}` | tenant_admin | DELETE |
| GET | `/v1/audit` | auditor, tenant_admin | READ (kendi kiracısı) |
| GET | `/v1/alerts` | tenant_admin, auditor | — |
| GET | `/v1/whoami` | tümü | — |
| GET | `/health` | — | — |

- **READ logları uygulama katmanında yazılır** (PostgreSQL'de SELECT trigger'ı yoktur). Okuma ve audit yazımı **aynı transaction'da** yapılır: log yazılamazsa veri de dönmez.
- **POLICY_VIOLATION tespiti:** RLS satırları sessizce filtreler, hata vermez. Bu yüzden `GET /v1/secrets/{id}` 0 satır döndüğünde, SECURITY DEFINER bir `secret_exists(id)` fonksiyonu ile ID'nin **başka bir kiracıda var olup olmadığı** kontrol edilir; varsa `POLICY_VIOLATION` loglanır. İstemciye her iki durumda da aynı `404` döner (varlık sızdırılmaz).
- Rol yetkisi olmayan çağrı → `403` + `POLICY_VIOLATION`.
- Tüm girdiler Pydantic v2 ile doğrulanır (`secret_name`: `^[a-zA-Z0-9_.-]{1,128}$`, payload max boyut, UUID tipleri). Pagination `limit` ≤ 100.

---

## 8. SIEM motoru

### 8.1 Çalışma modeli (`siem/worker.py`)
- `LISTEN audit_events` → bildirim gelince kural turu (debounce: 1 sn)
- Ek olarak her 10 sn'de periyodik tur (bildirim kaçarsa güvenlik ağı)
- Anchor her 60 sn, artımlı doğrulama her 30 sn, tam doğrulama komutla
- Her kural yalnızca `last_processed_log_id`'den sonrasını + pencere kadar geriye bakar (tüm tabloyu taramaz)

### 8.2 Kurallar

| rule_id | Senaryo | Severity | Aksiyon | Eşleme |
|---|---|---|---|---|
| `EXFIL_BURST` | Bir aktör 1 dk içinde > N kayıt okudu | CRITICAL | API anahtarı iptal | MITRE T1213 (Data from Information Repositories) |
| `BRUTE_FORCE_IP` | Aynı `/32` (IPv4) veya `/64` (IPv6) ağdan W sürede ≥ N `AUTH_FAIL` | HIGH | IP / `/64` CIDR bloğu (TTL'li) | MITRE T1110.001 / T1110.004 |
| `CRED_STUFFING` | Aynı `/32` (IPv4) veya `/64` (IPv6) ağdan W sürede ≥ K **farklı** anahtar prefix'i denendi | HIGH | IP / `/64` CIDR bloğu | MITRE T1110.004 |
| `BRUTE_FORCE_KEY` | Aynı `key_prefix` hedefine W sürede ≥ N `AUTH_FAIL` | HIGH | Sadece alarm (DoS önlemek için iptal yok) | MITRE T1110.001 |
| `CROSS_TENANT_PROBE` | Bir aktörden W sürede ≥ N `POLICY_VIOLATION` | HIGH | API anahtarı iptal | OWASP API1:2023 (BOLA) |
| `INTEGRITY_FAILURE` | AES-GCM çözme / AAD doğrulaması başarısız (`integrity:%`) | CRITICAL | Alarm | MITRE T1565.001 |
| `EVIDENCE_TAMPERED` | Aday tespit penceresinde sahte/replay `app_sig` kanıtı | CRITICAL | Otomatik aksiyon bastırılır (`SUPPRESSED_TAMPERED_EVIDENCE`) | MITRE T1565.001 |
| `CHAIN_INTEGRITY` | Doğrulayıcı (9 kontrol) ihlal buldu | CRITICAL | Alarm + (opsiyonel) yazımı kilitle bayrağı | MITRE T1070 (Indicator Removal) |
| `DEFAULT_PARTITION_HIT` | Default partition'da satır var | LOW | — | — |

Eşikler `detection_rules` ve `organizations` tablolarından okunur (kiracı bazlı override).

### 8.3 Örnek tespit sorgusu — EXFIL_BURST
```sql
WITH reads AS (
  SELECT log_id, tenant_id, actor_id, api_key_id, created_at,
         COUNT(*) OVER (
           PARTITION BY tenant_id, actor_id
           ORDER BY created_at
           RANGE BETWEEN INTERVAL '1 minute' PRECEDING AND CURRENT ROW
         ) AS reads_in_window
  FROM audit_logs
  WHERE action_type = 'READ'
    AND created_at >= %(since)s - INTERVAL '1 minute'
)
SELECT DISTINCT ON (r.tenant_id, r.actor_id)
       r.tenant_id, r.actor_id, r.api_key_id, r.reads_in_window, r.created_at
FROM reads r
JOIN organizations o USING (tenant_id)
WHERE r.reads_in_window > o.exfil_threshold_per_min
  AND r.created_at >= %(since)s
ORDER BY r.tenant_id, r.actor_id, r.reads_in_window DESC;
```
> `EXPLAIN ANALYZE` ile `(tenant_id, actor_id, action_type, created_at)` indeksinin ve partition pruning'in kullanıldığı gösterilmeli.

### 8.4 Active response (`siem/response.py`)
- Tüm aksiyonlar **idempotent** (zaten iptal edilmişse tekrar etmez).
- Alarm + aksiyon **tek transaction**'da: `INSERT security_alerts ... ON CONFLICT (dedup_key) DO NOTHING` → eklendiyse aksiyonu uygula.
- Aksiyon sonrası audit'e `ADMIN` tipinde kayıt düşülür (SIEM'in kendi hareketleri de zincirde).
- `DRY_RUN=true` env ile aksiyonsuz mod (README'de false positive tartışmasıyla birlikte).

---

## 9. Saldırı simülatörü (`simulator/attack_scenarios.py`)

Tek komut: `make simulate` (veya `docker compose run --rm simulator`).

Akış (renkli terminal çıktısı, her adımda ✅/❌):
1. **Setup:** 2 kiracı (`acme`, `globex`), kullanıcılar ve API anahtarları oluştur
2. **Normal trafik:** ~30 sn makul hızda okuma/yazma → **alarm olmamalı** (false positive kontrolü)
3. **Brute-force:** geçersiz anahtarlarla hızlı denemeler → `BRUTE_FORCE_IP` + IP bloğu → sonraki istek `403`
4. **Credential stuffing:** farklı prefix'lerle denemeler → `CRED_STUFFING`
5. **Cross-tenant probe:** `acme` anahtarıyla `globex` sır ID'leri → hep `404`, ama `CROSS_TENANT_PROBE` alarmı
6. **Exfiltration:** geçerli anahtarla toplu listeleme → `EXFIL_BURST` → anahtar iptal → sonraki istek `401`
7. **Rogue DBA — 6 alt senaryo** (doğrudan superuser bağlantısıyla, her biri izole kiracıda):
   - a) Ortadan bir satırı `DELETE` → `SEQ_GAP` tespiti
   - b) Bir satırın `ip_address`'ini `UPDATE` → `HASH_MISMATCH`, tam `log_id` raporu
   - c) Satır silip **sonraki tüm hash'leri yeniden hesapla** → yalnızca **`ANCHOR_MISMATCH`** yakalar (projenin en önemli demosu)
   - d) Son K satırı sil (truncation) → `TRUNCATION` yakalar
   - e) `session_replication_role = replica` ile doğru hash'li sahte satır → `FORGED_ROW`
   - f) Gerçek `READ` satırını replica modunda replay et → `EVIDENCE_TAMPERED` (masum anahtar iptal edilmez) + `REPLAYED_ROW`
8. **DBA düz metin göremez:** superuser ile `SELECT ciphertext FROM vault_secrets` → anlamsız byte'lar; satırlar arası ciphertext takası → API çözmede `InvalidTag`
9. **Özet tablo:** senaryo → beklenen alarm → bulunan alarm → aksiyon → PASS/FAIL. Herhangi biri FAIL ise çıkış kodu ≠ 0 (CI'da kullanılır).

---

## 10. Benchmark (`database/benchmarks/`)

- **Veri:** `generate_synthetic_logs.sql` ile **5–10 milyon** satır, 6 aylık dağılım, 50 kiracı, gerçekçi dağılımlar (çoğunluk READ, az AUTH_FAIL).
  - Not: Bulk üretim hash trigger'ı ile çok yavaş olur. Benchmark için aynı yapıda, trigger'sız `bench.audit_logs` şeması kullanılır; bu README'de açıkça belirtilir.
- **Karşılaştırmalar** (`EXPLAIN (ANALYZE, BUFFERS, SETTINGS)`):
  1. Zaman aralığı sorgusu: indekssiz Seq Scan vs BRIN vs B-Tree (indeks **boyutları** da karşılaştırılır — BRIN'in asıl artısı)
  2. Exfiltration sorgusu: indekssiz vs kompozit indeks
  3. Brute-force sorgusu: tam indeks vs partial index
  4. Partitioned vs partitionsız tablo: partition pruning etkisi
- Sonuçlar `results/` altına `.txt` olarak kaydedilir ve README'de özet tablo (süre, okunan buffer, indeks boyutu).

---

## 11. Testler ve CI

### 11.1 Pytest
Testler gerçek PostgreSQL'e karşı çalışır (Docker Compose'taki `db` servisi). Her test kendi kiracılarını oluşturur.

| Dosya | Kapsam |
|---|---|
| `test_rls_isolation.py` | A kiracısı B'yi göremez/değiştiremez; bağlamsız oturum 0 satır görür; INSERT'te başka tenant_id ile WITH CHECK hatası; pool'da bağlam sızıntısı yok; `vault_app_role` audit'te UPDATE/DELETE yapamaz; SIEM `vault_secrets`'ı göremez |
| `test_crypto.py` | Şifrele/çöz döngüsü; her kayıtta farklı nonce; ciphertext/tag değişince `InvalidTag`; AAD uyuşmazlığında (satır takası) hata; KEK rotasyonu sonrası okuma |
| `test_hash_chain.py` | Genesis; seq ardışıklığı; DB hash == Python hash; DELETE/UPDATE/yeniden hesaplama/truncation tespitleri |
| `test_hash_chain_concurrency.py` | Aynı zincire 20 paralel bağlantıdan 1000 insert → çatallanma yok, seq boşluksuz, doğrulayıcı temiz |
| `test_anchoring.py` | İmza doğrulama; anchor dosyası kurcalanınca tespit |
| `test_siem_detections.py` | Her kural için: eşik altı → alarm yok, eşik üstü → alarm + doğru aksiyon; dedup (aynı olay 2. turda tekrar alarm üretmez) |

### 11.2 GitHub Actions (`ci.yml`)
- `docker compose up -d db` → init script'leri → `pytest` → `simulator` (kısa mod) → başarısızsa job fail
- `ruff` + `mypy` (strict olmayan) lint
- README'de CI badge

---

## 12. Fazlar ve kabul kriterleri

| Faz | İçerik | Kabul kriteri |
|---|---|---|
| **F1 — Temel** | Docker Compose, roller, şema, partition'lar, grant'lar | `make up` temiz çalışır; rol yetki testleri geçer |
| **F2 — İzolasyon** | RLS politikaları, `lookup_api_key`, `tenant_transaction`, API key auth, `/health` ve `/v1/whoami` | `test_rls_isolation.py` tamamen yeşil |
| **F3 — Kriptografi** | Envelope encryption, AAD, KEK rotasyonu, şifreli Vault CRUD endpoint'leri | `test_crypto.py` yeşil; DB'de düz metin yok |
| **F4 — Denetim zinciri** | Trigger, `chain_head`, kolon bazlı audit INSERT, `log_auth_failure`, `secret_exists`, READ/POLICY_VIOLATION/ADMIN loglama | `test_hash_chain*.py` yeşil (eşzamanlılık dahil) |
| **F5 — Anchoring + Doğrulayıcı** | Ed25519 `anchor.py` (zincirli JSONL), `verifier.py` (7 kontrol), `06_seed_detection_rules.sql`, `siem` servisi + ayrık `anchors` volume'u | Rogue DBA senaryolarının tamamı (`test_anchoring.py`) yakalanır |
| **F6 — SIEM** | Worker, kurallar, active response, dedup | `test_siem_detections.py` yeşil |
| **F7 — Simülatör** | `attack_scenarios.py` | Tüm senaryolar PASS, çıkış kodu 0 |
| **F8 — Benchmark + Doküman** | Benchmark, README, EER (Mermaid), threat model, detection_rules.md, CI | README'de sonuç tabloları, CI yeşil |

---

## 13. Kapsam dışı / YAPMA listesi

- ORM kullanma (SQLAlchemy ORM vb.)
- Web dashboard / frontend yazma (v1'de yok; terminal çıktısı + `/v1/alerts` yeterli)
- Merkle tree, blokzincir, harici timestamp otoritesi (RFC 3161) — v2 fikirleri olarak README'ye not düş
- Gerçek KMS/HSM entegrasyonu (arayüz hazır, uygulama yerel)
- ML tabanlı anomali tespiti (kurallar bilinçli olarak deterministik ve açıklanabilir)
- `pgaudit` zorunlu değil; README'de "üretimde READ logları için alternatif" olarak anılır

---

## 14. README'de mutlaka olması gerekenler

1. 30 saniyelik özet + mimari diyagram (Mermaid)
2. `make up && make simulate` ile hızlı başlangıç
3. Simülatör çıktısından ekran görüntüsü/GIF
4. **"Neden hash zinciri tek başına yetmez?"** bölümü (anchoring gerekçesi — projenin en güçlü anlatısı)
5. Threat model özeti + kapsam dışı
6. Benchmark tabloları
7. Tasarım kararları ve trade-off'lar (kiracı başına zincir, FOR UPDATE serileşmesi, SHA-256 vs bcrypt API key, READ loglamanın maliyeti)
8. Bilinen sınırlamalar ve v2 yol haritası
