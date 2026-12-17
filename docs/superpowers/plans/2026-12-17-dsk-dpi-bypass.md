# dsk — Discord + Roblox DPI Aşma Aracı Uygulama Planı

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Türkiye'deki Discord ve Roblox engelini (DNS zehirleme + SNI tabanlı DPI + Discord ses UDP engeli) hazır araç kullanmadan, kendi yazdığımız Go koduyla aşan bir Windows CLI + servis.

**Architecture:** WinDivert sürücüsü ile paketler kullanıcı alanına çekilir; tüm mantık bizim Go paketlerimizde. Üç yakalama kanalı var: (1) giden DNS sorguları — hedef alan adları DoH ile çözülüp sahte olmayan cevap enjekte edilir, (2) giden TLS ClientHello paketleri — SNI hedefse paket bölünür/sahte paket önden gönderilir, (3) giden UDP — Discord ses IP keşfi ve STUN paketlerinden önce düşük TTL'li sahte paket gönderilir, hedef IP'lere QUIC düşürülerek TCP'ye zorlanır. Paket işleyiciler saf fonksiyondur (`[]byte` girer, `[]Out` çıkar), sürücü olmadan test edilir.

**Tech Stack:** Go 1.27 (kurulu: `go1.27.3 windows/amd64`), standart kütüphane, `golang.org/x/sys/windows` (syscall + servis yönetimi), WinDivert 2.2.2 sürücüsü (yalnızca `WinDivert.dll` + `WinDivert64.sys`).

**Spec:** Ayrı spec yok; tasarım kararları aşağıdaki "Tasarım" bölümünde. Kaynak araştırma: SplitWire-Turkey incelemesi (zapret/GoodbyeDPI/ByeDPI ayarları, sing-box TUN yöntemi).

## Tasarım

- **Neden WinDivert:** Windows'ta paket yakalamak imzalı çekirdek sürücüsü ister. Kendi sürücümüzü imzalatmak (EV sertifikası + Microsoft attestation) pratik değil. Bu yüzden tek dış parça WinDivert sürücüsü. Onu çağıran Go bağlaması, paket ayrıştırma, DNS, TLS, DoH, strateji, test, servis kodunun tamamı bizim.
- **Engel modeli (SplitWire kaynak kodundan):** Türk Telekom engelli adlar için `195.175.254.2` döndürür. Gerçek Discord adresleri `162.159.0.0/16` (Cloudflare) içinde. DPI, ClientHello SNI'sini okuyup bağlantıyı keser. Ses: Discord IP keşif paketi (74 bayt, ilk 4 bayt `0x00010046`) ve STUN (`Payload32[1] == 0x2112A442`) hedef alınır.
- **Hedef alan adları:** Discord: `discord.com discord.gg discordapp.com discordapp.net discord.media discordcdn.com discord.dev discord.new discord.gift discordstatus.com dis.gd discord.co`. Roblox: `roblox.com robloxlabs.com` (`rbxcdn.com` engelli değil, dokunulmaz).
- **DNS:** Hedef ad için A sorgusu → DoH cevabı enjekte edilir. Hedef ad için AAAA → boş NOERROR (hedef trafik IPv4'e zorlanır). Hedef olmayan sorgu → değişmeden geçer. DoH ulaşılamazsa → orijinal sorgu değişmeden geçer (internet asla kırılmaz).
- **DoH sunucuları (sırayla):** `https://1.1.1.1/dns-query`, `https://9.9.9.9/dns-query`, `https://8.8.8.8/dns-query`. Hepsi IP ile bağlanır, DNS'e ihtiyaç yok, SNI gönderilmez. Biçim: RFC 8484, `POST` ve `application/dns-message`.
- **TCP stratejileri (zapret hazır ayarlarından türetildi):**

  | Ad | Fake | Fooling | TTL | Split | Disorder |
  |---|---|---|---|---|---|
  | `tt` | evet | ttl | 4 | 0 | hayır |
  | `tt-alt` | evet | ttl | 3 | 0 | hayır |
  | `superonline` | evet | md5sig | 0 | 0 | hayır |
  | `vodafone` | hayır | — | 0 | 2 | hayır |
  | `nofake` | hayır | — | 0 | 2 | evet |
  | `fake-split` | evet | ttl | 4 | 2 | hayır |
  | `badsum-split` | evet | badsum | 0 | 2 | hayır |
  | `sni-split` | hayır | — | 0 | SNI ortası | hayır |

  TLS kayıt bölme (ByeDPI `--tlsrec`) paket seviyesinde yapılamaz. Yükü 5 bayt büyütür ve bağlantının kalan sıra numaralarını bozar. Bu yüzden kapsam dışı.
- **Ses UDP:** Hedef port 50000–65535, IP keşfi veya STUN paketi. Önce `Repeats` (varsayılan 6) adet, aynı uzunlukta sıfır yüklü, TTL'i `VoiceTTL` (varsayılan 4) olan sahte paket gider, sonra orijinal paket. Deneysel; ayarla kapatılabilir.
- **QUIC:** Hedef IP kümesine (statik `162.159.128.0/17` + DNS kanalının öğrendiği IP'ler) giden UDP/443 long-header paketleri düşürülür. Tarayıcı TCP'ye geri döner ve TCP kanalı devreye girer.
- **Komutlar:** `dsk test`, `dsk run [-preset ad]`, `dsk tune`, `dsk install`, `dsk uninstall`. Servis modunu `svc.IsWindowsService()` algılar.
- **Ayar dosyası:** `C:\ProgramData\dsk\config.json`.

## Global Constraints

- Modül adı: `dsk`. İkili dosya: `dsk.exe`. Sadece `windows/amd64` hedeflenir. Saf mantık paketleri her platformda test edilebilir olmalı.
- İzinli bağımlılıklar: standart kütüphane ve `golang.org/x/sys`. Başka modül eklenmez.
- İzinli harici ikililer: `WinDivert.dll` ve `WinDivert64.sys`, sürüm 2.2.2, `third_party/windivert/` altında, LGPLv3 lisans dosyasıyla.
- Sürücü kullanan dosyalar `_windows.go` sonekli olur. Diğer her paket `go test ./...` ile yönetici hakkı olmadan geçer.
- Hedef olmayan hiçbir paket değiştirilmez: yakalanan ama hedef olmayan paket bayt bayt aynı geri enjekte edilir.
- Her hata yolunda varsayılan davranış "orijinal paketi geçir". Paket düşürmek yalnızca QUIC kuralında ve orijinal paketin yerine geçen paketler gönderildiyse yapılır.
- Loglar `log/slog` ile yazılır, paket başına log yalnızca `-v` ile.

## Review Focus

1. Hedef ad için IPv6 üzerinden gelen DNS sorgusu: zehirli cevap sızmamalı, IPv6 paketiyle doğru cevap enjekte edilmeli. Test: Task 8 `TestHandleDNS_IPv6Query`.
2. İki TCP segmentine yayılan büyük ClientHello (Chrome Kyber, >1500 bayt): SNI ilk segmentteyse bulunmalı, değilse paket çökmeden aynen geçmeli. Test: Task 3 `TestSNI_TruncatedRecord`.
3. Tüm DoH sunucuları erişilemez: DNS sorgusu düşmemeli, orijinali geçmeli. Test: Task 8 `TestHandleDNS_ResolverFails_PassThrough`.
4. Servis durdurulunca veya çökünce trafik normal akmalı: WinDivert tutamaçları kapanmalı, takılı paket kalmamalı. Test: Task 9 elle doğrulama adımı.
5. Hedef olmayan ClientHello (`google.com`) ve büyük/küçük harf farklı SNI (`DISCORD.COM`): ilki bayt bayt aynı geçmeli, ikincisi hedef sayılmalı. Testler: Task 4 `TestMatch_CaseInsensitive`, Task 8 `TestHandleTCP_NonTargetUnchanged`.

---

## Dosya Yapısı

```
go.mod                          module dsk
cmd/dsk/main.go                 CLI ve servis giriş noktası
internal/packet/packet.go       IPv4/IPv6 + TCP/UDP ayrıştırma, yeniden kurma
internal/packet/checksum.go     IP/TCP/UDP sağlama toplamı
internal/dnsmsg/dnsmsg.go       DNS mesajı ayrıştırma ve cevap kurma (wire format)
internal/tlsparse/tlsparse.go   ClientHello algılama, SNI bulma, sahte ClientHello üretme
internal/targets/targets.go     Alan adı eşleme, statik CIDR, dinamik IP kümesi
internal/doh/doh.go             RFC 8484 DoH istemcisi + TTL önbelleği
internal/desync/tcp.go          TCP stratejileri (fake/split/disorder/fooling)
internal/desync/udp.go          Ses sahte paketi, QUIC algılama
internal/desync/presets.go      Hazır strateji listesi
internal/divert/divert_windows.go  WinDivert syscall bağlaması
internal/engine/handlers.go     Saf paket işleyiciler (DNS/TCP/UDP)
internal/engine/run_windows.go  Yakalama döngüleri
internal/probe/probe.go         DNS zehirleme ve TLS erişim testi
internal/config/config.go       config.json okuma/yazma
internal/tune/tune.go           Çalışan stratejiyi otomatik bulma
internal/service/service_windows.go  Windows servisi kur/kaldır/çalıştır
third_party/windivert/          WinDivert.dll, WinDivert64.sys, LICENSE
```

Paylaşılan tip `engine.Out` ve `desync.Out` aynı tiptir: `desync` paketinde tanımlanır.

```go
// internal/desync
type Out struct {
    Data    []byte // tam IP paketi, sağlama toplamları hesaplanmış
    Inbound bool   // true: makineye gelen paket gibi enjekte et
}
```

---

### Task 1: Proje iskeleti + `packet` paketi

**Files:**
- Create: `go.mod`, `.gitignore`, `internal/packet/packet.go`, `internal/packet/checksum.go`
- Test: `internal/packet/packet_test.go`

**Interfaces:**
- Produces:
  - `type Packet struct { IPv6 bool; Src, Dst netip.Addr; TTL uint8; Proto uint8 /*6 veya 17*/; SrcPort, DstPort uint16; Seq, Ack uint32; TCPFlags uint8; TCPOptions []byte; Payload []byte }`. İç alan olarak ham IP başlığı tutulur (ID, TOS ve diğer alanlar korunur).
  - `func Parse(b []byte) (*Packet, error)`: yalnızca TCP/UDP. IPv6 uzantı başlığı varsa `ErrUnsupported` döner.
  - `func (p *Packet) Clone() *Packet`
  - `func (p *Packet) Serialize() []byte`: uzunlukları ve IP/TCP/UDP sağlama toplamlarını yeniden hesaplar.
  - `func (p *Packet) SerializeBadChecksum() []byte`: L4 sağlama toplamı kasıtlı yanlış.
  - `func NewUDP(src, dst netip.Addr, srcPort, dstPort uint16, payload []byte) *Packet`: TTL 64. IPv4/IPv6, adres türüne göre seçilir.
  - `var ErrUnsupported`

- [ ] **Step 1: `git init`, `go mod init dsk`, `.gitignore` (`/dsk.exe`, `/dist/`)**

- [ ] **Step 2: Failing testleri yaz**

Testler gerçek paket baytlarıyla çalışır. Sabitleri Wireshark veya `NewUDP`+`Serialize` ile değil, testte elle yazılmış hex olarak koy: bir IPv4 TCP SYN+payload, bir IPv6 UDP DNS sorgusu.

```go
func TestParseSerialize_RoundTripIPv4TCP(t *testing.T)   // Parse(raw).Serialize() == raw (bayt bayt)
func TestParseSerialize_RoundTripIPv6UDP(t *testing.T)   // aynı, IPv6 UDP
func TestSerialize_RecomputesChecksumAfterPayloadChange(t *testing.T)
    // p.Payload = p.Payload[:2]; out := p.Serialize()
    // ipv4 total length == 20+tcpHdrLen+2; verifyChecksum(out) == true (testte bağımsız RFC 1071 yardımcı fonksiyon)
func TestSerializeBadChecksum_Differs(t *testing.T)      // L4 checksum != doğru değer
func TestParse_IPv6ExtensionHeader_Unsupported(t *testing.T) // errors.Is(err, ErrUnsupported)
func TestParse_Truncated(t *testing.T)                   // raw[:10] → hata, panik yok
```

- [ ] **Step 3: `go test ./internal/packet/` → FAIL (tanımsız sembol)**

- [ ] **Step 4: Uygula.** Sağlama toplamı RFC 1071'e göre, TCP/UDP için pseudo-header ile hesaplanır. IPv4'te UDP checksum 0 ise 0xFFFF yazılır.

- [ ] **Step 5: `go test ./internal/packet/` → PASS**

- [ ] **Step 6: Commit** `feat(packet): IPv4/IPv6 TCP/UDP parse ve serialize`

---

### Task 2: `dnsmsg` paketi

**Files:**
- Create: `internal/dnsmsg/dnsmsg.go`
- Test: `internal/dnsmsg/dnsmsg_test.go`

**Interfaces:**
- Produces:
  - `type Question struct { Name string /*küçük harf, sonda nokta yok*/; Type, Class uint16 }`
  - `type Message struct { ID uint16; Flags uint16; Questions []Question; raw []byte }`
  - `func ParseQuery(b []byte) (*Message, error)`: yalnızca QR=0 ve tam 1 soru. Sıkıştırma işaretçisini takip eder (döngü sınırı 16).
  - `func BuildQuery(id uint16, name string, qtype uint16) []byte`: DoH istemcisi için.
  - `func ParseAnswers(b []byte, qtype uint16) (addrs []netip.Addr, ttl uint32, rcode int, err error)`: DoH cevabından A/AAAA kayıtlarını çıkarır. CNAME atlanır, min TTL döner.
  - `func BuildResponse(q *Message, addrs []netip.Addr, ttl uint32) []byte`: ID ve soru bölümünü aynen yansıtır. Bayraklar QR=1, RD kopyalanır, RA=1, RCODE=0. Her adres için bir cevap kaydı yazılır, isim işaretçisi `0xC00C`.
  - `const TypeA = 1; TypeAAAA = 28`

- [ ] **Step 1: Failing testler**

```go
func TestParseQuery_A(t *testing.T)            // BuildQuery(0x1234,"Discord.com",TypeA) → Name=="discord.com", Type==1, ID==0x1234
func TestParseQuery_RejectsResponse(t *testing.T) // QR=1 → hata
func TestParseQuery_CompressionLoop(t *testing.T) // kendine işaret eden pointer → hata, panik yok
func TestBuildResponse_RoundTrip(t *testing.T)
    // q := ParseQuery(BuildQuery(7,"discord.com",TypeA))
    // r := BuildResponse(q, [162.159.128.233, 162.159.135.232], 300)
    // ParseAnswers(r, TypeA) → aynı 2 adres, ttl 300, rcode 0; r[0:2]==0x0007
func TestBuildResponse_EmptyAAAA(t *testing.T)  // addrs nil → ANCOUNT 0, RCODE 0
func TestParseAnswers_SkipsCNAME(t *testing.T)  // elle yazılmış CNAME+A cevabı → yalnızca A adresi
```

- [ ] **Step 2: `go test ./internal/dnsmsg/` → FAIL**
- [ ] **Step 3: Uygula**
- [ ] **Step 4: `go test ./internal/dnsmsg/` → PASS**
- [ ] **Step 5: Commit** `feat(dnsmsg): DNS sorgu/cevap wire format`

---

### Task 3: `tlsparse` paketi

**Files:**
- Create: `internal/tlsparse/tlsparse.go`
- Test: `internal/tlsparse/tlsparse_test.go`

**Interfaces:**
- Produces:
  - `func IsClientHello(payload []byte) bool`: `payload[0]==0x16 && payload[5]==0x01`, uzunluk ≥ 6.
  - `func SNI(payload []byte) (name string, offset int, ok bool)`: `offset`, SNI adının payload içindeki ilk baytı. Kayıt kesikse (ClientHello birden çok segmentte) eldeki baytlarla ayrıştırmayı dener. SNI eldeki baytların dışındaysa `ok=false` döner.
  - `func FakeClientHello(sni string, size int) []byte`: geçerli yapıda, verilen SNI'li bir ClientHello üretir. Padding uzantısıyla (0x0015) tam `size` bayta tamamlar. `size` < minimum ise minimum boyutta döner.

- [ ] **Step 1: Failing testler**

Test girdisi: `crypto/tls` ile `tls.Client` + `net.Pipe` kullanarak gerçek ClientHello yakalayan bir test yardımcısı (`captureClientHello(t, "discord.com")`).

```go
func TestSNI_RealClientHello(t *testing.T)      // name=="discord.com"; payload[offset:offset+11]=="discord.com"
func TestSNI_TruncatedRecord(t *testing.T)      // ch[:offset+11] → ok; ch[:offset-1] → ok==false, panik yok
func TestSNI_NoSNI(t *testing.T)                // ServerName boş ClientHello → ok==false
func TestIsClientHello(t *testing.T)            // gerçek ch → true; []byte{0x17,3,3,0,5,1} → false; kısa → false
func TestFakeClientHello(t *testing.T)          // f := FakeClientHello("www.google.com", 517): len==517, IsClientHello, SNI=="www.google.com"
```

- [ ] **Step 2: FAIL** — `go test ./internal/tlsparse/`
- [ ] **Step 3: Uygula.** Ayrıştırma sırası: kayıt başlığı (5) → handshake başlığı (4) → sürüm (2) → random (32) → session id → cipher suites → compression → extensions. Uzantı tipi 0 → server_name_list → host_name (tip 0). Her uzunluk sınır kontrolünden geçer.
- [ ] **Step 4: PASS**
- [ ] **Step 5: Commit** `feat(tlsparse): ClientHello SNI ayrıştırma ve sahte ClientHello`

---

### Task 4: `targets` paketi

**Files:**
- Create: `internal/targets/targets.go`
- Test: `internal/targets/targets_test.go`

**Interfaces:**
- Produces:
  - `var Discord, Roblox []string`: Tasarım bölümündeki listeler, birebir.
  - `type Set struct` (eşzamanlı kullanıma güvenli)
  - `func New(domains []string, staticCIDRs []netip.Prefix) *Set`
  - `func Default() *Set`: Discord + Roblox, statik `162.159.128.0/17`.
  - `func (s *Set) Match(name string) bool`: tam eşleşme veya `.`+suffix. Büyük/küçük harf duyarsız, sondaki nokta yok sayılır.
  - `func (s *Set) AddIPs(addrs []netip.Addr, ttl time.Duration)`
  - `func (s *Set) HasIP(a netip.Addr) bool`: statik CIDR veya süresi dolmamış dinamik IP.

- [ ] **Step 1: Failing testler**

```go
func TestMatch(t *testing.T)                 // "discord.com","cdn.discordapp.com","www.roblox.com" → true; "notdiscord.com","rbxcdn.com","google.com" → false
func TestMatch_CaseInsensitive(t *testing.T) // "DISCORD.COM", "gateway.Discord.gg." → true
func TestHasIP_Static(t *testing.T)          // 162.159.130.234 → true; 162.159.0.1 → false
func TestHasIP_DynamicExpiry(t *testing.T)   // AddIPs([128.116.1.1], 50ms) → true; 100ms sonra → false
```

- [ ] **Step 2: FAIL**
- [ ] **Step 3: Uygula.** Süre kontrolü için `now func() time.Time` alanı kullanılır, testte enjekte edilir. `time.Sleep` kullanılmaz.
- [ ] **Step 4: PASS** — `go test -race ./internal/targets/`
- [ ] **Step 5: Commit** `feat(targets): hedef alan adı ve IP kümesi`

---

### Task 5: `doh` paketi

**Files:**
- Create: `internal/doh/doh.go`
- Test: `internal/doh/doh_test.go`

**Interfaces:**
- Consumes: `dnsmsg.BuildQuery`, `dnsmsg.ParseAnswers`
- Produces:
  - `var DefaultServers = []string{"https://1.1.1.1/dns-query", "https://9.9.9.9/dns-query", "https://8.8.8.8/dns-query"}`
  - `type Resolver interface { Resolve(ctx context.Context, name string, qtype uint16) ([]netip.Addr, uint32, error) }`
  - `type Client struct { Servers []string; HTTP *http.Client }`
  - `func New(servers []string) *Client`: zaman aşımı 5 sn. Önbellek anahtarı `(name, qtype)`, TTL alt sınırı 60 sn, üst sınırı 3600 sn.
  - `func (c *Client) Resolve(ctx, name, qtype) ([]netip.Addr, uint32, error)`: sunucuları sırayla dener, ilk başarılı cevabı döner. Hepsi başarısızsa son hatayı döner.

- [ ] **Step 1: Failing testler** (`httptest.NewTLSServer` ile sahte DoH sunucusu; `Client.HTTP` olarak `srv.Client()` verilir)

```go
func TestResolve_UsesPOSTDnsMessage(t *testing.T) // sunucu: method POST, Content-Type "application/dns-message"; cevap A 162.159.128.233 → döner
func TestResolve_FallsBackToSecondServer(t *testing.T) // 1. sunucu 500 → 2. sunucunun cevabı
func TestResolve_AllFail(t *testing.T)            // err != nil
func TestResolve_Cache(t *testing.T)              // aynı sorgu 2 kez → sunucuya 1 istek
```

- [ ] **Step 2: FAIL**
- [ ] **Step 3: Uygula**
- [ ] **Step 4: PASS** — `go test -race ./internal/doh/`
- [ ] **Step 5: Elle doğrula:** `go test -run TestLive ./internal/doh/ -live` bayrağıyla gerçek 1.1.1.1'e `discord.com` sorgusu atılır. Sonuç `162.159.` ile başlamalı. Test `-live` bayrağı yoksa `t.Skip` yapar.
- [ ] **Step 6: Commit** `feat(doh): RFC 8484 DoH istemcisi`

---

### Task 6: `desync` TCP stratejileri + hazır ayarlar

**Files:**
- Create: `internal/desync/tcp.go`, `internal/desync/presets.go`
- Test: `internal/desync/tcp_test.go`

**Interfaces:**
- Consumes: `packet.Packet`, `tlsparse.SNI`, `tlsparse.FakeClientHello`
- Produces:
  - `type Out` (yukarıda tanımlı)
  - `type Strategy struct { Name string; Fake bool; Fooling string /*"ttl"|"badsum"|"md5sig"*/; TTL uint8; Split int; SplitSNI bool; Disorder bool; VoiceFake bool; VoiceTTL uint8; Repeats int }`
  - `func ApplyTCP(p *packet.Packet, s Strategy) []Out`: `p` bir ClientHello taşıyan giden TCP paketidir. Çıktı sırası:
    1. `Fake` açıksa: sahte paket. Aynı seq, yük `FakeClientHello("www.google.com", len(p.Payload))`. Fooling'e göre: `ttl` → IP TTL=`s.TTL`; `badsum` → `SerializeBadChecksum`; `md5sig` → TCP seçeneğine 18 baytlık kind 19 eklenir (digest sıfır).
    2. Bölme noktası `n`: `SplitSNI` → SNI offset + len/2; değilse `Split`. `0 < n < len(payload)` ise iki segment: `[0:n]` seq=s ve `[n:]` seq=s+n. Değilse orijinal tek paket. `Disorder` → ikinci segment önce gider.
  - `var Presets []Strategy`: Tasarım tablosundaki 8 satır, aynı sırayla. Hepsinde `VoiceFake: true, VoiceTTL: 4, Repeats: 6`.
  - `func PresetByName(name string) (Strategy, bool)`

- [ ] **Step 1: Failing testler** (girdi: Task 3'teki `captureClientHello` çıktısı, `packet.Packet` içine sarılmış. Yardımcı fonksiyonu `internal/testutil` yerine test dosyasına kopyala.)

```go
func TestApplyTCP_Split2(t *testing.T)
    // PresetByName("vodafone") → 2 Out; Out[0] payload len 2, seq=s; Out[1] payload = orig[2:], seq=s+2
func TestApplyTCP_Disorder(t *testing.T)   // "nofake" → Out[0].seq==s+2, Out[1].seq==s
func TestApplyTCP_FakeTTL(t *testing.T)
    // "tt" → 2 Out; Out[0] TTL==4, SNI=="www.google.com", seq==s; Out[1] bayt bayt orijinal (Serialize ile)
func TestApplyTCP_FakeBadsum(t *testing.T) // "badsum-split" → Out[0] checksum geçersiz; sonraki 2 Out geçerli
func TestApplyTCP_FakeMD5Sig(t *testing.T) // "superonline" → Out[0] TCP options içinde 0x13,0x12; data offset 4 bayt hizalı
func TestApplyTCP_SNISplit(t *testing.T)   // "sni-split" → bölme noktası SNI aralığı içinde
func TestApplyTCP_SplitBeyondPayload(t *testing.T) // Split=5000 → tek Out, orijinal
func TestPresets_Names(t *testing.T)       // 8 ad, tablo sırasıyla
```

- [ ] **Step 2: FAIL**
- [ ] **Step 3: Uygula**
- [ ] **Step 4: PASS**
- [ ] **Step 5: Commit** `feat(desync): TCP fake/split/disorder stratejileri`

---

### Task 7: `desync` UDP (ses + QUIC)

**Files:**
- Create: `internal/desync/udp.go`
- Test: `internal/desync/udp_test.go`

**Interfaces:**
- Produces:
  - `func IsDiscordIPDiscovery(payload []byte) bool`: len==74, `payload[0:4]==00 01 00 46`.
  - `func IsSTUN(payload []byte) bool`: len≥20, `payload[4:8]==21 12 A4 42`, `payload[0] < 0x40`.
  - `func IsQUICInitial(payload []byte) bool`: len≥1200 ve `payload[0]&0xC0 == 0xC0`.
  - `func ApplyVoice(p *packet.Packet, s Strategy) []Out`: `s.VoiceFake` kapalıysa yalnızca orijinal döner. Açıksa `s.Repeats` adet sahte paket (aynı uzunlukta sıfır yük, TTL=`s.VoiceTTL`) ve en sonda orijinal döner.

- [ ] **Step 1: Failing testler**

```go
func TestIsDiscordIPDiscovery(t *testing.T) // 74 bayt 00 01 00 46 ... → true; 73 bayt → false
func TestIsSTUN(t *testing.T)               // binding request örneği → true; cookie farklı → false
func TestIsQUICInitial(t *testing.T)        // 1200 bayt 0xC3... → true; 0x43... → false
func TestApplyVoice(t *testing.T)           // Repeats 6 → 7 Out; ilk 6 TTL 4 ve yük sıfır; son Out orijinal
func TestApplyVoice_Disabled(t *testing.T)  // VoiceFake=false → 1 Out
```

- [ ] **Step 2: FAIL** → **Step 3: Uygula** → **Step 4: PASS**
- [ ] **Step 5: Commit** `feat(desync): Discord ses ve QUIC algılama`

---

### Task 8: `engine` saf işleyicileri

**Files:**
- Create: `internal/engine/handlers.go`
- Test: `internal/engine/handlers_test.go`

**Interfaces:**
- Consumes: `packet`, `dnsmsg`, `tlsparse`, `targets.Set`, `doh.Resolver`, `desync.*`
- Produces:
  - `type Handlers struct { Targets *targets.Set; Resolver doh.Resolver; Strategy desync.Strategy; Log *slog.Logger }`
  - `func (h *Handlers) HandleDNS(ctx context.Context, raw []byte) []desync.Out`
    - Hedef değil veya ayrıştırılamıyor → `[{raw, Inbound:false}]` (değişmeden geçer).
    - Hedef + A → `Resolver.Resolve`. Başarılıysa `Targets.AddIPs`, ardından src/dst ve port yer değiştirmiş tek bir `Inbound:true` UDP cevabı döner (orijinal sorgu düşer). Hata → orijinal geçer.
    - Hedef + AAAA → boş cevap enjekte edilir.
  - `func (h *Handlers) HandleTCP(raw []byte) []desync.Out`: SNI hedefse `ApplyTCP`, değilse orijinal.
  - `func (h *Handlers) HandleUDP(raw []byte) []desync.Out`: QUIC initial + `Targets.HasIP(dst)` → `nil` (düşür). IP keşfi/STUN → `ApplyVoice`. Diğer → orijinal.

- [ ] **Step 1: Failing testler** (`fakeResolver` test içinde tanımlanır)

```go
func TestHandleDNS_TargetA(t *testing.T)
    // discord.com A sorgusu, resolver → 162.159.128.233
    // → 1 Out, Inbound, Src==orig.Dst, DstPort==orig.SrcPort, dnsmsg.ParseAnswers → 162.159.128.233
    // Targets.HasIP(162.159.128.233)==true
func TestHandleDNS_TargetAAAA_Empty(t *testing.T)
func TestHandleDNS_IPv6Query(t *testing.T)            // IPv6 UDP sorgu → IPv6 cevap, adresler ters
func TestHandleDNS_NonTargetPassThrough(t *testing.T) // google.com → Out[0].Data == raw, Inbound false; resolver çağrılmadı
func TestHandleDNS_ResolverFails_PassThrough(t *testing.T)
func TestHandleTCP_TargetSplit(t *testing.T)          // discord.com ClientHello + "vodafone" → 2 Out
func TestHandleTCP_NonTargetUnchanged(t *testing.T)   // google.com ClientHello → Out[0].Data == raw
func TestHandleUDP_QUICToTargetDropped(t *testing.T)  // dst 162.159.130.234:443 → nil
func TestHandleUDP_QUICToOtherPasses(t *testing.T)    // dst 142.250.1.1:443 → raw
func TestHandleUDP_VoiceFake(t *testing.T)            // IP keşif paketi → 7 Out
```

- [ ] **Step 2: FAIL** → **Step 3: Uygula** → **Step 4: PASS**
- [ ] **Step 5: Commit** `feat(engine): DNS/TCP/UDP paket işleyicileri`

---

### Task 9: WinDivert bağlaması + yakalama döngüsü

**Files:**
- Create: `internal/divert/divert_windows.go`, `internal/engine/run_windows.go`, `third_party/windivert/{WinDivert.dll,WinDivert64.sys,LICENSE}`
- Test: `internal/divert/divert_windows_test.go` (yönetici gerektirir; değilse `t.Skip`)

**Interfaces:**
- Produces:
  - `type Address [80]byte`. WinDivert 2.x `WINDIVERT_ADDRESS` düzeni: `func (a *Address) Outbound() bool`, `SetOutbound(bool)`, `IfIdx() uint32`.
  - `type Handle struct`; `func Open(filter string, priority int16) (*Handle, error)`: DLL `exe` dizininden yüklenir, `windows.NewLazyDLL` + `WinDivertOpen(filter, WINDIVERT_LAYER_NETWORK=0, priority, 0)`.
  - `func (h *Handle) Recv(buf []byte) (int, Address, error)`, `func (h *Handle) Send(pkt []byte, addr Address) error`, `func (h *Handle) Close() error`.
  - `func Run(ctx context.Context, h *Handlers) error` (engine): üç tutamaç açar ve her biri için bir goroutine çalıştırır. `ctx` bitince hepsini `Close` eder. Paket işleme `Recv → Handle* → her Out için Send` şeklindedir, Out.Inbound'a göre adresin yönü ayarlanır. Filtreler:
    - DNS: `outbound and !loopback and udp.DstPort == 53`
    - TCP: `outbound and !loopback and tcp.DstPort == 443 and tcp.PayloadLength > 5 and tcp.Payload[0] == 0x16 and tcp.Payload[5] == 0x01`
    - UDP: `outbound and !loopback and !impostor and ((udp.DstPort == 443 and udp.PayloadLength >= 1200) or (udp.DstPort >= 50000 and udp.PayloadLength >= 20))`

- [ ] **Step 1: WinDivert 2.2.2'yi indir.** Kaynak: resmi `basil00/WinDivert` GitHub release (`WinDivert-2.2.2-A.zip`). Zip'i yeni boş bir klasöre aç. Sadece `x64/WinDivert.dll`, `x64/WinDivert64.sys` ve `LICENSE` dosyalarını `third_party/windivert/` altına kopyala. SHA256 değerlerini `third_party/windivert/SHA256SUMS` dosyasına yaz.
- [ ] **Step 2: Failing test:** `TestOpenClose` — `Open("false", 0)` başarılı, `Close` hata vermiyor. Yönetici değilse skip.
- [ ] **Step 3: Uygula.** Kapatırken önce `WinDivertShutdown(WINDIVERT_SHUTDOWN_BOTH=3)`, sonra `WinDivertClose` çağrılır, böylece bekleyen `Recv` döner. Tutamaç kapanınca sürücü filtreyi kaldırır, trafik normale döner.
- [ ] **Step 4: Yönetici PowerShell'de:** `go test ./internal/divert/` → PASS
- [ ] **Step 5: Elle doğrula (Review Focus 4):** Geçici bir `main` yazmaya gerek yok, Task 10'daki `dsk run` ile doğrula. `dsk run` sonrası Ctrl+C → `Resolve-DnsName google.com` ve `curl https://google.com` çalışmalı.
- [ ] **Step 6: Commit** `feat(divert): WinDivert syscall bağlaması ve yakalama döngüsü`

---

### Task 10: `probe` + `config` + CLI (`test`, `run`)

**Files:**
- Create: `internal/probe/probe.go`, `internal/config/config.go`, `cmd/dsk/main.go`
- Test: `internal/probe/probe_test.go`, `internal/config/config_test.go`

**Interfaces:**
- Produces:
  - `type TLSResult int` sabitleri: `TLSOk, TLSReset, TLSTimeout, TLSError`
  - `type HostResult struct { Host string; SystemIPs, DoHIPs []netip.Addr; DNSPoisoned bool; TLS TLSResult }`
  - `func CheckHost(ctx context.Context, host string, r doh.Resolver, sys func(ctx context.Context, host string) ([]netip.Addr, error)) HostResult`: `DNSPoisoned` = sistem IP'leri ile DoH IP'leri ayrık kümeler. TLS testi sistem IP'sinin ilkine yapılır, SNI=host, zaman aşımı 5 sn. Sertifika doğrulanır.
  - `var ProbeHosts = []string{"discord.com", "gateway.discord.gg", "cdn.discordapp.com", "www.roblox.com", "apis.roblox.com"}`
  - `func CheckAll(ctx, r) []HostResult`
  - `type Config struct { Preset string; Custom *desync.Strategy; DoHServers []string; VoiceFake bool }`
  - `func Path() string` → `%ProgramData%\dsk\config.json`
  - `func Load(path string) (Config, error)`: dosya yoksa varsayılan döner: `Preset:"tt"`, `DoHServers: doh.DefaultServers`, `VoiceFake: true`.
  - `func Save(path string, c Config) error`
  - CLI: `dsk test` (yönetici gerekmez, rapor basar), `dsk run [-preset ad] [-v]` (yönetici değilse `"yönetici olarak çalıştırın"` mesajıyla çıkar).

- [ ] **Step 1: Failing testler**

```go
func TestCheckHost_Poisoned(t *testing.T)   // sys → 195.175.254.2, doh → 162.159.128.233 → DNSPoisoned true
func TestCheckHost_Clean(t *testing.T)      // aynı IP → false
func TestCheckHost_TLSOk(t *testing.T)      // httptest TLS sunucusu, sys → 127.0.0.1:port; host "example.com" → TLSOk (test için CheckHost'a port ve RootCAs enjekte edecek iç fonksiyon checkHost kullanılır)
func TestConfig_DefaultWhenMissing(t *testing.T)
func TestConfig_SaveLoadRoundTrip(t *testing.T)
```

- [ ] **Step 2: FAIL** → **Step 3: Uygula** → **Step 4: PASS** — `go test ./...`
- [ ] **Step 5: Derle:** `go build -o dist/dsk.exe ./cmd/dsk` ve `third_party/windivert/*` → `dist/`
- [ ] **Step 6: Elle doğrula (yönetici PowerShell):**
  1. `dist\dsk.exe test` → engelli hatta `discord.com` için `DNS: zehirli` ve/veya `TLS: reset/timeout`.
  2. Ayrı pencerede `dist\dsk.exe run -preset tt -v` çalıştır.
  3. `dist\dsk.exe test` → `TLS: ok`. Discord uygulaması açılıp mesaj yüklüyor olmalı.
  4. `dsk run`'ı Ctrl+C ile durdur → internet normal çalışmalı.
- [ ] **Step 7: Commit** `feat: probe, config ve dsk test/run komutları`

---

### Task 11: `tune` (otomatik strateji bulma)

**Files:**
- Create: `internal/tune/tune.go`
- Modify: `cmd/dsk/main.go` (`tune` komutu)
- Test: `internal/tune/tune_test.go`

**Interfaces:**
- Consumes: `desync.Presets`, `probe.CheckAll`, `engine.Run`, `config.Save`
- Produces:
  - `type Runner func(ctx context.Context, s desync.Strategy) (stop func(), err error)`
  - `type Checker func(ctx context.Context) bool`: tüm `ProbeHosts` için TLSOk olmalı.
  - `func Find(ctx context.Context, presets []desync.Strategy, run Runner, check Checker) (desync.Strategy, bool)`: her ayar için çalıştır, 1 sn bekle, kontrol et, durdur. İlk başarılı ayar döner. Önceden çalışan ayar varsa onu `stop` etmeden sıradakine geçmez.

- [ ] **Step 1: Failing testler**

```go
func TestFind_ReturnsFirstWorking(t *testing.T) // check 3. ayarda true → presets[2], true; run 3 kez, stop 3 kez çağrıldı
func TestFind_NoneWorks(t *testing.T)           // false; her run için stop çağrıldı
func TestFind_ContextCancel(t *testing.T)       // ctx iptal → hemen döner, açık runner kalmaz
```

- [ ] **Step 2: FAIL** → **Step 3: Uygula** (bekleme süresi `Find` içine parametre olarak değil, paket değişkeni `settleDelay` olarak; testte 0 yapılır) → **Step 4: PASS**
- [ ] **Step 5: Elle doğrula:** yönetici `dist\dsk.exe tune` → çalışan ayar adını basar ve `C:\ProgramData\dsk\config.json` içine yazar.
- [ ] **Step 6: Commit** `feat(tune): çalışan stratejiyi otomatik bulma`

---

### Task 12: Windows servisi (`install` / `uninstall`)

**Files:**
- Create: `internal/service/service_windows.go`
- Modify: `cmd/dsk/main.go`

**Interfaces:**
- Produces:
  - `const Name = "dsk"`, `DisplayName = "dsk Discord/Roblox DPI bypass"`
  - `func Install(exePath string) error`: `mgr.CreateService`, `StartAutomatic`, argüman yok. Kurtarma eylemi: 5 sn sonra yeniden başlat (3 kez). Ardından servisi başlatır. Servis zaten varsa durdur, sil, yeniden oluştur.
  - `func Uninstall() error`: durdur (10 sn bekle) ve sil. Servis yoksa hata vermez.
  - `func RunService(run func(ctx context.Context) error) error`: `svc.Run`. Stop/Shutdown → ctx iptal → `engine.Run` döner → tutamaçlar kapanır.
  - `main`: `svc.IsWindowsService()` true ise config yükler ve `RunService` çalıştırır, CLI'ye girmez.
  - `install`: exe + DLL + SYS dosyalarını `C:\Program Files\dsk\` dizinine kopyalar ve oradan kurar. `uninstall` önce servisi kaldırır, sonra bu dizini siler. Çalışan exe bu dizindeyse Windows onu silemez. Bu durumda diğer dosyaları siler ve `C:\Program Files\dsk` dizinini elle silme mesajı basar.

- [ ] **Step 1: Uygula.** Bu katman ince bir OS sarmalayıcısı; birim testi yok, doğrulama elle yapılır.
- [ ] **Step 2: Elle doğrula (yönetici):**
  1. `dist\dsk.exe install` → `sc query dsk` çıktısında `STATE: 4 RUNNING`.
  2. `dsk test` → tüm hostlar `TLS: ok`.
  3. Bilgisayarı yeniden başlat → servis çalışıyor, Discord açılıyor.
  4. `dist\dsk.exe uninstall` → `sc query dsk` çıktısında `1060` (servis yok). `C:\Program Files\dsk` dizini silinmiş. İnternet normal.
- [ ] **Step 3: `go vet ./...` ve `go test ./...` → temiz**
- [ ] **Step 4: Commit** `feat(service): Windows servisi kurulum ve kaldırma`
