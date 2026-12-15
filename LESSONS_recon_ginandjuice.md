# LESSONS — Recon Subagent di ginandjuice.shop (kenapa AI scanner kita gagal)

## Konteks
User minta subagent (Claude, bukan AI 7B kita) cari bug di target live legal ginandjuice.shop
(lab PortSwigger). Tujuan: paham kenapa scan_agentic (AI 7B kita) gagal + usul tool baru.

## 2 BUG KEBUKTI (by-evidence, non-destruktif GET)
### BUG 1 — SQLi boolean-based di param `category` (BUKAN productId!)
- `category=Gin` -> 9 produk; `category=Gin' OR 1=1-- -` -> 18 (bocor semua)
- `category=Gin' AND 1=1-- -` -> 9 (true); `AND 1=2-- -` -> 0 (false); `Gifts'` -> HTTP 500
- PENTING: 500 generik, TIDAK bocor SQL error string -> konfirmasi via DIFERENSIAL boolean (count), bukan error-leak.

### BUG 2 — Reflected XSS di `searchTerm` via breakout string-JS (BUKAN <svg> polos!)
- Input masuk ke `var searchText = '<INPUT>';`. Single-quote di-escape (`\'`, aman).
- Backslash bypass: `\';alert(document.domain)//` -> output `var searchText = '\\';alert(document.domain)//';`
  (backslash ditutup `\\`, string berakhir, lalu alert() jalan sebagai JS murni).
- `<svg>` polos ke-escape jadi `&lt;svg&gt;` -> jalur HTML-injection MATI; yg jalan spesifik konteks string-JS.

### Yang TIDAK ketemu (jujur): XSS /blog?search (nggak refleksi), SQLi/XSS productId & postId (validasi 400), CORS catalog aman.

## KENAPA AI 7B KITA GAGAL (3 sebab konkret)
1. **Param SALAH**: AI nembak `productId` (ada validasi, aman). Param rentan = `category`/`searchTerm`,
   ketemu subagent lewat PARSE form+link, AI kita NEBAK (wordlist /catalog/filter -> 404).
2. **Metode SQLi salah**: seeder kita cari SQL-error signature. Target ini SQLi BOOLEAN-ONLY
   (nggak ada error, 500 generik) -> scanner MISS. Perlu boolean-diff COUNT.
3. **Metode XSS salah**: seeder kita cek marker <svg> mentah di HTML. Target ini butuh breakout
   string-JS backslash -> <svg> ke-escape -> MISS.

## 4 TOOL BARU yang diusulkan subagent (nutup gap di atas)
1. **Boolean-differential SQLi prober** (tanpa error-leak): kirim triplet base/AND1=1/AND1=2,
   bandingin JUMLAH item/panjang respons. Verdict = base≈TRUE≠FALSE. Artefak = delta count.
   -> signature evidence BARU selain regex SQL-error. (seeder-live kita UDAH ada boolean-diff
   tapi threshold panjang; ini usul pakai COUNT item, lebih presisi.)
2. **JS-string context reflector + escaping-bypass mutator**: deteksi input kebalik di `var x='...'`,
   auto-coba breakout `'-alert(1)-'`, `\';alert(1)//`, `</script>`; bedain `\'` (aman) vs `'` mentah.
   -> nutup XSS yg <svg>-polos miss. (BARU, kita belum punya.)
3. **Reflection-context classifier**: satu param kebalik di 3 konteks (href/JSON/JS-string).
   Tandai konteks tiap refleksi -> pilih payload cocok per konteks. -> jaga FP=0 + presisi. (BARU.)
4. **Param/path discovery dari parse HTML+form** (bukan wordlist tebakan): auto-ekstrak nama param
   dari <form>+href. -> recon target asing akurat, hemat request. (BARU; _params_from kita baru
   ambil dari URL+history, belum parse form HTML target.)

## PELAJARAN BESAR
- **"AI galak di kandang" terbukti SEBABNYA**: bukan cuma cold-start bank, tapi (a) nebak param
  bukan parse, (b) metode deteksi kita terlalu sempit (SQL-error-only, XSS-svg-only) -> target
  asing yg variannya beda = MISS walau bug-nya ADA.
- **Target asli (PortSwigger) bug-nya "diam"**: SQLi tanpa error, XSS cuma breakout konteks khusus.
  Deteksi by-evidence kita harus punya signature buat varian "diam" ini, bukan cuma yg "berisik".
- Subagent (Claude) NEMU bug yg AI 7B kita miss -> konfirmasi: gap = disposisi+teknik, bukan
  target aman. Tool baru (parse-param, boolean-count, JS-breakout) bisa nutup -> ORKESTRASI lagi.

## Arah konkret (belum dikerjain, nunggu keputusan user)
- Tambah param-discovery parse-form ke _params_from (biar AI nembak param bener).
- Tambah signature boolean-diff-count + JS-breakout ke seeder-live + _custom_exploit_evidence.
- Uji ulang: kalau AI dikasih param bener + metode bener -> harusnya nembus category/searchTerm.
