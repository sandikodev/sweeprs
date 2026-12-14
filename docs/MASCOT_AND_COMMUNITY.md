# Maskot, Komunitas, dan Sudut Pandang Pengguna `sweeprs`

> **Status:** Living community & brand-direction document — accepted working direction, not yet a
> character-production specification.  
> **Canonical mascot today:** Sweepy the Fox (`docs/assets/sweepy-mascot.png`).  
> **Scope:** product philosophy, user contexts, an original Indonesian-fauna character ensemble,
> community roles, IP guardrails, visual evolution, and implementation routing.  
> **Companion docs:** [Native GUI design](DESIGN_CPUI_MIGRATION.md) ·
> [Agentic MCP & Skills](AGENTIC_MCP_AND_SKILLS.md) ·
> [Ideas & contribution routing](IDEAS_AND_PROPOSALS.md) ·
> [Community RFCs](COMMUNITY_DISCUSSIONS.md) · [Maintainers](../MAINTAINERS.md)

---

## Executive summary (English)

`sweeprs` should not present its internal machinery as the user-facing story. People do not buy a
pipeline or a checklist of interfaces; they open the utility because a laptop feels full or heavy, a
desktop drive is exhausted by caches and duplicates, a phone or tablet in a Terminal/Termux-style
context is running out of room, a development machine has accumulated reproducible artifacts, or a
server has quietly filled with logs and container layers.

The mascots therefore follow **user pain in context**, not architecture diagrams. Sweepy remains the
single public protagonist. Supporting characters — proposed here as original fauna inspired by
Indonesia's forests, rivers, savannas, islands, and seas — appear only when their problem appears:
the largest space hogs, identical duplicates, a guardian that refuses unsafe actions, a rescuer that
brings things back, or a guide that shows the safe route. The villain is not a cute thief character.
It is the anomaly itself: blind deletion, misleading speed claims, unsafe path traversal, and other
engineering defects the whole team exists to prevent and repair.

This document records that direction so contributors can extend it without copying any existing
children's television characters, names, costumes, silhouettes, or catchphrases.

## Ringkasan eksekutif (Bahasa Indonesia)

Dokumen ini adalah catatan lengkap kesepakatan diskusi mengenai masa depan maskot `sweeprs`,
filosofi produk, dan cara komunitas memakainya. Intinya sederhana:

1. **Pengguna membeli rasa lega di perangkatnya, bukan mempelajari mesin internal.**
   Laptop terasa penuh dan berat, drive desktop habis oleh cache dan duplikat, tablet/ponsel berbasis
   terminal kekurangan ruang, mesin pengembang menumpuk artefak, atau server diam-diam dipenuhi log.
   Di sinilah produk harus berbicara.
2. **Sweepy tetap protagonis publik.** Karakter lain bukan parade wajib. Setiap karakter hanya tampil
   ketika masalah yang diwakilinya memang sedang dihadapi pengguna.
3. **Karakter pendukung dirancang orisinal dari fauna Indonesia** — bekantan Kalimantan, penyu,
   jalak Bali, badak Jawa, orangutan, kakatua, tarsius, banteng, tupai, dan rusa Bawean — bukan
   penyalinan karakter serial anak mana pun.
4. **Villain-nya adalah anomali dan kecacatan engineering**, bukan rubah pencuri yang dibuat lucu.
   Anomali berupa sampah yatim, symlink/reparse berbahaya, penghapusan buta, klaim kecepatan palsu,
   dan string path yang diperlakukan sebagai perintah.
5. **Maintainer dan kontributor adalah penjelajah yang memperbaiki anomali itu.** Sweepy adalah
   wajah produk; manusia nyata yang memelihara proyek tetap tampil sebagai manusia nyata di
   dokumentasi, bukan diubah menjadi karakter kartun.
6. **Rilisan awal boleh penuh warna; seiring produk dikenal, visual menjadi semakin subtle.**
   Evolusi ini disengaja. Bukan identitas yang datar dan statis selama-lamanya.

---

## 1. Koreksi framing: pengguna tidak membeli jargon

Kesepakatan terpenting dari diskusi ini adalah perubahan titik pandang.

### 1.1 Mekanisme internal adalah fondasi, bukan spanduk produk

Di dalam proyek terdapat istilah teknis yang memang diperlukan untuk keselamatan dan interoperabilitas.
Tetapi istilah itu tidak harus menjadi judul cerita bagi semua pengguna. Pengguna awam tidak perlu
menghafal nama mekanisme sebelum laptopnya lega. Pengguna terminal tidak perlu disambut karakter
konsumen. Pengguna agen tidak boleh diberi kesan bahwa otomatisasi berarti bebas bertindak tanpa izin.

Mekanisme internal diterjemahkan menjadi jaminan yang dapat dipahami:

| Bahasa internal | Terjemahan untuk pengguna awam | Terjemahan untuk pengguna ahli |
| --- | --- | --- |
| Memeriksa dulu sebelum mengubah apa pun | “Dicek dulu, belum ada yang dibuang.” | Tetap dapat melihat kandidat, alasan, ukuran, dan aturan yang cocok. |
| Rencana terikat sidik jari dan diverifikasi ulang | “Yang dibersihkan persis seperti yang terakhir kamu setujui; kalau berubah, berhenti dulu.” | `plan_digest`, `expected_digest`, profil, dan kebijakan diperiksa ulang sebelum mutasi. |
| Penyimpanan sementara yang dapat dikembalikan | “Disimpan dulu di tempat aman, bisa dikembalikan.” | Entri karantina dipentaskan dengan manifes, dapat di-restore, di-purge, atau di-prune berdasarkan umur. |
| Batas keselamatan dan wilayah terlarang | “Ada hal yang tidak akan disentuh.” | `SafetyPolicy`, prefix terlindungi, `confined_roots`, postur batas, dan batas anggaran per proses tetap ditampilkan bila diperlukan. |
| Saran manual tanpa eksekusi otomatis | “Ini hanya catatan; kerjakan dengan cara aplikasi/sistemnya sendiri.” | Kandidat advisory tetap terlihat, tetapi diblokir dari mutasi otomatis. |
| Otomasi oleh agen AI | “Otomatisasi tetap harus minta izin dalam batas yang kamu tetapkan.” | Tool hanya menerima rencana yang dihasilkan pemeriksaan; kebijakan operator membatasi risiko, ukuran, dan penghapusan permanen. |

Perhatikan: terjemahan di atas **bukan pengganti kontrak teknis**. Kontrak itu hidup di
[ARCHITECTURE.md](../ARCHITECTURE.md), [AGENTIC_MCP_AND_SKILLS.md](AGENTIC_MCP_AND_SKILLS.md), dan
kode `sweeprs-core`. Yang berubah adalah urutan penyajian: hasil dirasakan dulu, mekanisme dibuka
ketika pengguna membutuhkannya.

### 1.2 Satu produk, banyak pintu — pengguna hanya memakai satu pintu

Proyek memiliki beberapa permukaan. Bagi proyek, kesemuanya penting. Bagi seorang pengguna,
biasanya hanya satu permukaan yang relevan pada satu waktu. Oleh karena itu:

- Pengguna GUI tidak boleh merasa harus peduli pada terminal atau agen.
- Pengguna terminal tidak boleh dipaksa menonton maskot besar yang tidak membantunya bekerja.
- Pengguna agen adalah operator manusia atau tim yang mengatur batas agen; agen sendiri bukan
  persona pemasaran yang berbicara kepada pengguna awam.
- Dokumentasi boleh lengkap, tetapi layar utama harus memilih satu konteks dan menyelesaikannya.

Ini sejalan dengan model dua sumbu di [COMMUNITY_DISCUSSIONS.md](COMMUNITY_DISCUSSIONS.md): **semantik
dan keselamatan harus seragam**, tetapi **cara penyajian boleh khusus per konteks**. Maskot mengikuti
aturan yang sama. Ia tidak boleh menciptakan kemampuan baru, kebijakan baru, atau janji baru.

### 1.3 Janji produk yang jujur

Rumusan kerja yang disepakati:

> **`sweeprs` membantu laptop dan desktop terasa lega dan lebih ringan lagi dengan membereskan sisa
> cache serta tumpukan aplikasi profesional, tanpa menyentuh data yang berarti bagi pengguna.**

Batas kejujurannya sama pentingnya dengan kalimatnya:

- “Lebih ringan” hanya boleh diklaim sejauh sebab yang benar-benar ditangani: ruang yang terisi,
  beban startup yang terlihat, cache yang memang dapat dibuat ulang, atau artefak yang membuat
  aplikasi/tool terasa berat.
- Membersihkan cache **tidak** menyembuhkan RAM penuh, CPU lambat, baterai lemah, disk rusak,
  malware, atau proses aplikasi yang memang berat.
- “Aman” tidak berarti semua tindakan tanpa risiko. Artinya risiko terlihat sebelum tindakan,
  tindakan berisiko dibatasi, dan tindakan yang dapat dikembalikan tidak diubah diam-diam menjadi
  penghapusan permanen.
- Tidak ada klaim yang boleh dibuat hanya karena terdengar menjual. Tagline yang baik harus tetap
  benar setelah pengguna memeriksanya.

---

## 2. Lanskap pembanding: CCleaner hanya contoh yang dikenal

CCleaner berguna sebagai contoh yang sangat dikenal pengguna Windows, tetapi bukan garis finis.
Kompetisi sebenarnya ditentukan oleh pekerjaan pengguna:

| Pekerjaan pengguna | Pembanding yang lebih tepat | Pelajaran untuk `sweeprs` |
| --- | --- | --- |
| “Windows saya penuh sampah bawaan.” | Storage Sense, Disk Cleanup, PC Manager | Harus jelas, tenang, dan tidak menakuti pengguna awam. |
| “Drive saya habis, oleh apa?” | WinDirStat, TreeSize, Baobab | Visualisasi beban terbesar lebih penting daripada daftar folder teknis. |
| “Laptop lambat menyala.” | Autoruns, Task Manager, manajer startup bawaan | Beri visibilitas dan kendali; jangan melakukan edit buta yang berbahaya. |
| “Bersihkan tanpa iklan dan tanpa gelap.” | BleachBit dan pembersih transparan lain | Aturan dan dampaknya harus dapat diperiksa, bukan kotak hitam. |
| “Penyimpanan macOS/Linux saya habis.” | Pengelola penyimpanan bawaan macOS, Baobab, Stacer | Ikuti konvensi sistem setempat; jangan memaksa metafora Windows. |
| “Cache pengembang saya belasan GB.” | prune bawaan Docker/Cargo/npm/pip/pnpm/uv dan alat toolchain | Hormati cara tiap tool membuat ulang datanya; lindungi lockfile dan keadaan aktif. |
| “Ada file kembar di mana-mana.” | Pencari duplikat khusus | Cocokkan isi, bukan hanya nama; tunjukkan mengapa dua file dianggap sama. |
| “Agen AI saya jangan liar.” | Kebijakan operator, review rencana, alat dengan gerbang izin | Otomasi harus terbatas, terlihat, dan dapat berhenti. |

Kesimpulan brandingnya: `sweeprs` tidak perlu berteriak “alternatif CCleaner terbaik di segala hal”.
Ia lebih kuat sebagai **pendamping beres-beres yang transparan, hati-hati, bebas telemetri/iklan,
dan sadar konteks perangkat**.

---

## 3. Peta pengguna menurut perangkat dan rasa sakitnya

Tabel ini adalah kompas utama pengembangan maskot dan copywriting. Setiap baris adalah satu dunia.
Karakter tidak boleh melompati baris tanpa alasan.

| Dunia pengguna | Perangkat & situasi | Rasa sakit yang terasa | Bahasa yang tepat | Karakter yang boleh tampil |
| --- | --- | --- | --- | --- |
| **Pemilik laptop Windows sehari-hari** — pelajar, pekerja, keluarga | Laptop sekolah/kerja, sering drive sistem sempit, banyak aplikasi berjalan saat login | “C: penuh”, “laptop berat”, “kenapa lama sekali?” | “Legakan ruang”, “yang aman saja”, “jangan sentuh yang penting” | Sweepy; Banteng untuk beban terbesar; Badak untuk penjagaan |
| **Pemilik desktop Windows** — gamer, kreator, editor, streamer | PC dengan beberapa drive dan aplikasi profesional yang rakus ruang | Cache shader/game, render, proyek, duplikat ekspor, overlay, dan startup berlapis | “Temukan yang paling rakus”, “pisahkan kembaran”, “jangan ganggu proyek” | Sweepy, Banteng, Tupai, Penyu |
| **Pengguna macOS/Linux sehari-hari** | Laptop kantor/rumah dengan cache aplikasi, thumbnail dan log yang menumpuk secara diam-diam | Sistem terasa sesak walau pengguna tidak merasa menyimpan file besar | Nama aplikasi dan akibat praktisnya, bukan jalur direktori mentah | Sweepy, Jalak, Tupai |
| **Pengembang di laptop/desktop** | Mesin kerja dengan IDE, registry paket, build, container, dan cermin unduhan | Cache toolchain belasan GB; takut build rusak bila dibersihkan | “Cache yang bisa dibuat ulang”, “ada batas umur”, “lockfile dan proses aktif aman” | Penyu, Tupai, Badak, sebagian Jalak |
| **Tablet/ponsel dalam konteks Termux** | Perangkat sentuh kecil, terminal Termux, ruang sangat terbatas | Aplikasi dan cache membuat penyimpanan cepat habis; layar kecil dan baterai terbatas | Sangat singkat, sentuhan besar, bahasa awam; jangan berpura-pura sebagai aplikasi mobile konsumen khusus bila bentuk produknya belum itu | Beka secara ringan, Sweepy kecil; prioritas tetap keterbacaan |
| **Operator terminal/server** | SSH, headless, CI, server rumahan, WSL/container | Log dan artefak menumpuk; pekerjaan harus dapat diulang dan diaudit | Bahasa operator: sumber aturan, ukuran, hasil, dan panduan manual | Jalak dan Kakatua dalam teks; maskot visual minimal |
| **Tim/operator agen AI** | Agen memakai alat lokal dengan izin terbatas | Agen bisa salah paham dan terlalu jauh | “Dalam batas ini”, “tunjukkan rencananya”, “berhenti bila berubah” | Pasukan agen hidup di dokumentasi/prompt/skill, bukan dekorasi layar konsumen |
| **Pengguna perangkat lawas/aksesibilitas** | Laptop lama, layar kecil, penglihatan rendah, input sentuh/keyboard terbatas | Aplikasi berat dan teks kecil justru menambah beban | Label besar dan jelas; maskot tidak pernah menjadi satu-satunya penanda status | Siluet kecil opsional; teks selalu utama |

### 3.1 Catatan kejujuran soal tablet dan ponsel

Repo saat ini memiliki rule pack Android/Termux dan adapter yang sadar sandbox Termux, tetapi itu
**tidak sama** dengan aplikasi Android konsumen yang berdiri sendiri. Dokumentasi, materi rilis, dan
maskot tidak boleh mengesankan dukungan yang belum benar-benar dikirim. Jika suatu hari ada aplikasi
sentuh khusus, tampilannya harus dirancang untuk layar kecil dan konteks penyimpanan ponsel — bukan
sekadar GUI desktop yang diperkecil.

### 3.2 Pintu utama rilis awal

Arah kerja yang paling kuat dari diskusi ialah menjadikan **pengguna Windows laptop/desktop yang
menginginkan perangkatnya lega dan enteng** sebagai pintu utama untuk memahami produk. Konteks
pengembang, terminal, dan agen tetap merupakan keunggulan struktural, tetapi bukan pintu pertama
bagi pengguna yang belum mengenal proyek.

Ini adalah keputusan hierarki penyajian, bukan keputusan untuk membuang konteks lain. Statusnya
tetap terbuka untuk ditinjau komunitas dengan bukti penggunaan nyata.

---

## 4. Batas IP dan originalitas (non-negosiable)

Maskot `sweeprs` yang sudah ada didokumentasikan sebagai ilustrasi orisinal dengan lisensi
`MIT OR Apache-2.0` dan tanpa beban karakter pihak ketiga
([DESIGN_CPUI_MIGRATION.md](DESIGN_CPUI_MIGRATION.md)). Prinsip itu diperluas ke seluruh ensemble:

### 4.1 Yang tidak boleh dilakukan

- Tidak memakai nama karakter serial televisi anak tertentu untuk tokoh, produk, skill, prompt,
  variabel, atau aset apa pun.
- Tidak meniru siluet, kostum, aksesori khas, palet warna ikonik, atau gimmick visual yang membuat
  karakter langsung dikenali sebagai berasal dari serial tersebut.
- Tidak meminjam frasa tangkapan, lagu, pola dialog, atau gelar yang menjadi cap serial asalnya.
- Tidak menggambar ulang peta kertas yang bernyanyi, tas perkakas yang berbicara, monyet berbusana
  khas sahabat petualang, rubah bertopeng pencuri, atau perlengkapan perjalanan yang menjadi merek
  dagang visualnya.
- Tidak menggunakan aset, font logo, tangkapan layar, atau turunan dari karya pihak ketiga tanpa
  lisensi dan atribusi yang sah.

### 4.2 Yang boleh dilakukan

- Memakai **fungsi arketipe generik** yang sudah ada jauh sebelum serial mana pun: penjelajah,
  sahabat setia, penunjuk rute, penjaga gerbang, penyelamat, pengumpul, perawat taman, dan
  perayaan keberhasilan.
- Mewujudkannya kembali sebagai spesies Indonesia dengan anatomi, habitat, dan perilaku sendiri.
- Menggunakan nama orisinal yang diperiksa terhadap merek dagang dan kebingungan publik.
- Menjelaskan inspirasi fungsi secara internal di dokumen pengarahan seperti ini, tanpa menamai
  karakter final mengikuti karya asalnya.

### 4.3 Soal rubah yang sudah ada

Sweepy adalah seekor rubah. Itu menciptakan tanggung jawab diferensiasi ekstra karena rubah juga
muncul sebagai pencuri dalam kartun anak referensi. Diferensiasinya harus visual dan perilaku:

- Sweepy membawa **sapu bersih**, bukan kantong hasil curian.
- Sweepy memakai **perisai** untuk pose penjagaan dan **kaca pembesar** untuk memeriksa; bukan
  topeng perampok atau sarung tangan pencuri.
- Sweepy tidak pernah mengambil file pengguna. Ia memeriksa, lalu meminta izin sebelum memindahkan
  apa pun ke tempat aman.
- Frasa publiknya dapat berputar pada gagasan orisinal bahasa Indonesia seperti “sapu dulu, cek
  dulu”, **bukan** padanan terjemahan dari tangkapan kartun mana pun.

### 4.4 Soal figur budaya yang sakral

Monyet pendamping yang diusulkan di bawah ini adalah **bekantan**, spesies asli Kalimantan. Sifat
kesetiaan, keberanian, dan kesediaan menolongnya boleh terinspirasi secara umum dari tradisi
pahlawan monyet Indonesia, tetapi karakter ini **bukan** penggambaran tokoh suci mana pun dan tidak
boleh memakai nama, atribut keagamaan, atau ikonografi tokoh tersebut. Jika komunitas menilai suatu
desain terlalu dekat dengan figur sakral, desain itu harus diubah — bukan diperdebatkan demi lelucon.

---

## 5. Filosofi inti: ekosistem adalah filesystem

Ensemble fauna bukan stiker yang ditempel pada jendela. Ia adalah model mental yang sama dengan
keselamatan filesystem proyek:

| Konsep ekologi | Konsep filesystem di `sweeprs` | Makna bagi pengguna |
| --- | --- | --- |
| Habitat memiliki batas dan hanya penghuninya yang boleh beraktivitas di dalamnya | `TargetProfile`, postur batas (`direct_host`, `isolated_guest`, `scoped_sandbox`, `container`, `privileged_override`), dan `confined_roots` | “Kami bekerja hanya dalam wilayah yang kamu tunjukkan.” |
| Memasuki habitat lain harus melewati penjaga | `SafetyPolicy::authorize_path`, `protected_prefixes`, batas artefak immutable, dan gerbang host-bridge WSL | “Ada yang tidak boleh disentuh walau penyebabnya sepele.” |
| Spesies parasit menyamar sebagai penghuni | Symlink, junction/reparse point, dan tautan leluhur yang tidak boleh diikuti | “Yang berpura-pura menjadi jalan pintas tidak akan kami ikuti.” |
| Hutan dilintasi tanpa menginjak semua tanah | Traversal kernel `O_NOFOLLOW`/`openat`, pemeriksaan `st_dev`, dan penolakan berjalan lintas mount | “Kami mengukur tanpa menerobos batas yang tidak perlu.” |
| Hewan dipindahkan ke suaka sementara, bukan dibunuh | Karantina sebagai tempat penampungan yang dapat dikembalikan | “Bila ternyata dibutuhkan lagi, ia bisa pulang.” |
| Taman dirawat dengan petak dan musim | Filter cakupan yang sama pada pemeriksaan dan tindakan: glob pengecualian, umur minimum, file tersembunyi | “Pengecualianmu dihormati pada semua tahap.” |
| Rambu konservasi: lihat, catat, jangan sentuh | Kandidat advisory-only yang tampil tetapi tidak dimutasi otomatis | “Beberapa hal memang harus ditangani pemilik sistemnya.” |
| Pemandu memberi rute, bukan berjalan menggantikanmu | Rute bertahap dan keterampilan operator yang membawa pengguna melalui izin | “Kamu tetap pengemudi; kami penunjuk jalan.” |

Metafora ini menjaga dua hal tetap benar pada saat yang sama: fauna Indonesia terasa hidup, dan
keselamatan filesystem tidak berubah menjadi dongeng yang menyembunyikan risiko.

---

## 6. Sweepy hari ini: protagonis yang sudah terpasang

Sebelum menambah siapa pun, fondasi yang nyata di repo adalah Sweepy.

| Bukti yang ada | Isi |
| --- | --- |
| `README.md` dan `docs/assets/sweepy-mascot.png` | Sweepy the Fox adalah maskot utama publik dengan aset PNG transparan 512×512. |
| `apps/sweeprs-gui/assets/` | Varian `sweepy-happy.png`, `sweepy-scanning.png`, `sweepy-shield.png`, `sweepy-sleep.png`, `sweepy-tray.png`, `sweepy-icon.png`, dan `sweepy.ico`. |
| `apps/sweeprs-gui/src/state/mod.rs` | Pose dipilih dari state: sibuk → scanning, selesai/bebas temuan → happy, selain itu → pose normal; shield dan sleep dipakai konteks manajemen/pengaturan. |
| `crates/sweeprs-tui/src/mascot.rs` | Versi terminal 16×8 dalam ANSI truecolor half-block, berasal dari avatar Sweepy agar tidak bergantung pada dekoder gambar. |
| `apps/sweeprs-gui/src/views/health_check.rs` | Sweepy menjadi hero layar pemeriksaan pertama dengan bahasa yang meyakinkan: tidak ada yang dipindah/dihapus pada tahap periksa. |
| `docs/DESIGN_CPUI_MIGRATION.md` §4 | Identitas dicatat orisinal dan dilisensikan bersih untuk didistribusikan. |

Kesimpulan desainnya: **jangan mengganti Sweepy.** Peran barunya adalah wajah publik yang tetap
sama ketika karakter lain bertambah. Sweepy adalah pembawa pengguna masuk ke masalahnya; fauna lain
adalah sahabat yang dipanggil oleh masalah.

---

## 7. Cast Fase 1: pasukan agen asli (`agent squad`)

Fase pertama yang disepakati berfokus pada kemampuan dukungan agen secara native — bukan karena
semua pengguna harus peduli, tetapi karena di sanalah Sweepy membutuhkan sahabat.

Fakta pendukungnya di repo:

- MCP server sinkron berbasis stdio JSON-RPC 2.0 dengan **9 tool**, **3 resource**, dan **3 prompt**.
- Tiga skill portabel: safe cleanup, WSL audit, dan rule authoring.
- Kontrak dua tahap yang memaksa agen memeriksa sebelum bertindak.

Nama di bawah adalah **usulan kerja**. Nama final memerlukan pemeriksaan merek dagang, kemudahan
pengucapan lintas bahasa, dan persetujuan maintainer desain.

### 7.1 Beka si Bekantan — sahabat monyet dari sungai Kalimantan

| Dimensi | Usulan |
| --- | --- |
| Spesies & habitat | Bekantan (*Nasalis larvatus*), primata endemik Kalimantan yang hidup di hutan sungai dan bakau; wajah krem, hidung panjang, perut buncit, dan pandai berenang. |
| Mengapa bekantan, bukan monyet kartun generik? | Siluetnya khas Indonesia, tidak sakral, tidak menyerupai monyet ungu berbusana sahabat petualang dari serial mana pun, dan hidupnya memang menyeberangi batas darat–air. Statusnya yang terancam oleh hilangnya habitat memberi bobot ekologis tanpa perlu slogan. |
| Fungsi arketipe | Sahabat setia yang antusias: bertanya, mengulang, dan menemani pemimpin melewati setiap gerbang. |
| Peran di `sweeprs` | Pemimpin agent squad dan pendamping Sweepy untuk konteks agen. Ia mengendus profil perangkat, mengingatkan urutan kerja yang aman, dan menuntut persetujuan sebelum ada tindakan yang mengubah keadaan. |
| Terjemahan ke kode | `system_profile`; gerbang konfirmasi di antara pemeriksaan dan penerapan; skill safe-cleanup sebagai “perilaku” hariannya. |
| Pembeda visual | Rompi sungai teal, sepatu hiking cokelat-hijau, dan hidung panjang sebagai “pengendus” profil. **Bukan** kostum monyet sahabat kartun mana pun. |
| Kalimat kunci yang aman | “Sudah dicek? Sudah sesuai izinnya? Baru kita lanjut.” |
| Fase tampil | Docs/prompt/skill agen sejak awal; GUI hanya di konteks otomatisasi/agents atau About bila relevan. Jangan muncul di layar utama pengguna awam Windows. |

**Catatan budaya:** bekantan membuat ensemble langsung terasa Indonesia tanpa mengambil figur suci.
Sifat “setia yang berani menyeberang untuk membantu” adalah nilai manusia universal yang dapat
diwujudkan pada seekor bekantan tanpa mengklaim karakter tersebut adalah tokoh pewayangan.

### 7.2 Tara si Penyu — rumah berjalan para rule pack

| Dimensi | Usulan |
| --- | --- |
| Spesies & habitat | Penyu laut yang bermigrasi melintasi samudera dan kembali untuk bertelur. |
| Fungsi arketipe | Pembawa bekal perjalanan — tetapi diwujudkan sebagai makhluk hidup bercangkang, bukan benda yang berbicara. |
| Peran di `sweeprs` | Memikul katalog aturan: **13 pack dan 57 aturan** saat dokumen ini ditulis (lihat [CATALOG.md](../CATALOG.md)); cangkangnya menjadi metafora tempat penampungan sementara dan brankas pemeriksaan yang lambat-hati. |
| Terjemahan ke kode | `list_rules`, resource katalog rule, validasi pack, dan daftar target yang layak. |
| Pembeda visual | Pola tempurung mengikuti segmen katalog; langkahnya pelan karena validator tidak boleh terburu-buru. |
| Kalimat kunci | “Semua yang boleh dibuka ada catatannya.” |

### 7.3 Lala si Jalak — pemandu rute yang bernyanyi

| Dimensi | Usulan |
| --- | --- |
| Spesies & habitat | Jalak Bali, burung endemik Bali yang terancam dan dikenal dengan kicauan serta jambulnya. |
| Fungsi arketipe | Penunjuk rute yang memberi urutan langkah dengan lagu pendek yang mudah diingat. |
| Peran di `sweeprs` | Menunjukkan jalan bertahap: kenali perangkat → lihat aturan yang cocok → periksa kandidat → minta izin → tindak lanjut. Ia juga menavigasi daftar target virtual dan konteks batas WSL/container. |
| Terjemahan ke kode | `list_targets`, alur `system_profile` → `list_rules` → pemeriksaan; prompt/skill audit batas; navigasi Disk Analyzer. |
| Pembeda visual | Bulu putih-hitam Jalak Bali dengan coretan biru di sekitar mata; **bukan** lembaran peta kertas berkaki atau berwajah. |
| Kalimat kunci | “Satu langkah dulu. Kita lihat petanya sebelum berjalan.” |

### 7.4 Raka si Badak — penjaga gerbang yang tidak bisa ditawar

| Dimensi | Usulan |
| --- | --- |
| Spesies & habitat | Badak Jawa dari Ujung Kulon, salah satu mamalia paling langka di dunia. |
| Fungsi arketipe | Penjaga jembatan yang hanya membuka jalan setelah teka-teki dijawab dengan benar — di sini “teka-teki” adalah verifikasi rencana dan izin. |
| Peran di `sweeprs` | Personifikasi `SafetyPolicy`: wilayah terlarang, immutable root, batas risiko dan anggaran, serta penolakan untuk kandidat advisory. |
| Terjemahan ke kode | Resource kebijakan efektif, hasil `blocked_by_policy`, `allow_host_bridge=false` secara default, dan pemeriksaan ulang sebelum mutasi. |
| Pembeda visual | Cula tunggal sebagai simbol kunci satu arah; postur besar yang tenang, bukan monster kartun yang mengancam. |
| Kalimat kunci | “Berhenti. Yang ini bukan wilayahmu.” |

### 7.5 Utan si Orangutan — penyelamat yang mengembalikan yang hidup

| Dimensi | Usulan |
| --- | --- |
| Spesies & habitat | Orangutan Kalimantan/Sumatra, dikenal atas lengan panjang dan kehidupan kanopinya. |
| Fungsi arketipe | Sepupu penyelamat yang berani masuk hutan untuk menemukan yang tersesat lalu membawanya pulang. |
| Peran di `sweeprs` | Personifikasi pemulihan: mengembalikan entri karantina ke tempat asal, termasuk penggabungan pohon direktori yang hati-hati. |
| Terjemahan ke kode | `quarantine_list`, `quarantine_restore`, dan panduan restorasi pada laporan. |
| Pembeda visual | Lengan panjang yang menjangkau jauh tanpa merusak; ekspresi lembut, bukan superhero manusia. |
| Kalimat kunci | “Yang tersimpan belum hilang. Kita antar pulang.” |

Di lapisan komunitas, Utan juga menjadi lambang korps kontributor penyelamat: mereka memperbaiki bug,
memulihkan jalur yang salah sasaran, dan membersihkan lanskap dari anomali. Organisasi manusianya
tetap tercatat di `MAINTAINERS.md` dan riwayat kontribusi.

### 7.6 Kakatua — pengulang disiplin untuk banyak klien agen

| Dimensi | Usulan |
| --- | --- |
| Spesies & habitat | Kakatua jambul-kuning Indonesia, burung peniru suara yang vokal. |
| Fungsi arketipe | Makhluk yang mengulang instruksi sampai hafal — diadaptasi menjadi disiplin mengulang prosedur aman. |
| Peran di `sweeprs` | Prompt MCP dan skill portabel yang membawa prosedur yang sama ke berbagai klien agen tanpa mengubah aturannya. |
| Terjemahan ke kode | Prompt `safe-disk-triage`, `dev-cache-cleanup`, `wsl-boundary-audit`; tiga file `SKILL.md`. |
| Pembeda visual | Jambul kuning tegak saat ada peringatan izin; jinak saat sekadar membaca status. |
| Kalimat kunci | “Ulangi aturannya dengan persis sama di setiap klien.” |

### 7.7 Tarsi si Tarsius — mata besar untuk event dan kabar selesai

| Dimensi | Usulan |
| --- | --- |
| Spesies & habitat | Tarsius Sulawesi dengan mata yang sangat besar relatif terhadap tubuhnya. |
| Fungsi arketipe | Penonton kecil yang merayakan selesainya perjalanan; di sini lebih tepat menjadi saksi yang waspada. |
| Peran di `sweeprs` | Personifikasi `EngineEvent`, progres, dan laporan hasil: ia melihat perubahan state dan memberi ritme “sedang bekerja / selesai / ada yang terhenti”. |
| Terjemahan ke kode | Aliran `EngineEvent`, laporan eksekusi, banner sukses, dan notifikasi tray. |
| Pembeda visual | Mata raksasa yang membaca log; bukan trio musisi kartun. Perayaan dilakukan lewat kilau mata dan gerakan kecil, bukan kostum pesta. |
| Kalimat kunci | “Sudah tercatat. Ini yang berubah dan ini yang tidak.” |

### 7.8 Si Blorok — villain berupa anomali, bukan tokoh pencuri

| Dimensi | Usulan |
| --- | --- |
| Wujud | Gumpalan non-creature: cache yatim, berkas duplikat, symlink rusak, fragmen `rm -rf` liar, string path yang menyamar sebagai perintah, dan klaim kecepatan yang tidak terbukti. Nama kerja “Blorok” dipilih karena menggambarkan belang/corengan, bukan nama tokoh lain. |
| Fungsi arketipe | Daya tarik untuk “ambil dan hapus sekarang” — kebalikan dari seluruh janji produk. |
| Perilaku | Menggoda pengguna dan agen agar melompati pemeriksaan, mengikuti jalan pintas berbahaya, atau menganggap semua yang besar pasti sampah. |
| Terjemahan ke kode | Penghapusan buta tanpa rencana terverifikasi; mengikuti symlink/reparse; mempercayai isi path; menghapus kandidat advisory secara paksa; janji “ngacir” tanpa sebab. |
| Respons pasukan | Badak memblokir gerbangnya, Tara menampungnya, Utan menyelamatkan yang sehat, Beka menuntut jawaban izin, Lala menunjukkan rute sah, dan Sweepy memimpin pembersihan yang dapat dipertanggungjawabkan. |
| Aturan visual | Boleh muncul sebagai glitch peringatan pada konfirmasi berbahaya dan dokumentasi insiden. **Tidak boleh** dibuat imut, tidak boleh diberi dialog lucu, tidak boleh menjadi maskot merchandise. Ia adalah kerusakan yang harus diperbaiki. |

---

## 9. Cast Fase 2: ekosistem seluruh aplikasi

Setelah pasukan agen stabil, fauna berikut memperluas metafora ke tab GUI dan pekerjaan komunitas.
Semuanya tetap mengikuti aturan: satu karakter hanya muncul untuk masalahnya.

| Karakter usulan | Spesies & habitat | Masalah pengguna | Permukaan utama | Catatan desain |
| --- | --- | --- | --- | --- |
| **Rara si Rusa Bawean** | Rusa Bawean, spesies endemik Pulau Bawean yang terancam | Pengaturan cakupan: mana yang dimasukkan, mana yang dikecualikan, situs tepercaya, batas umur file | Pengaturan cakupan GUI; penulisan dan pemeliharaan rule pack | Tukang kebun yang merawat petak; referensi visualnya tanduk dan taman, bukan karakter kebun kartun. |
| **Balo si Banteng** | Banteng, sapi hutan ikonik savana Baluran dan taman nasional lain | Drive penuh oleh file raksasa yang tidak terlihat | Disk Analyzer; ringkasan Health Check | Balon pengangkat boleh menjadi metafora ukuran, tetapi banteng bukan tiruan pemeran hewan berkendara kartun. |
| **Tupi si Tupai** | Tupai/tupai tanah Indonesia yang menyimpan makanan di banyak tempat | File kembar yang memakan ruang dua kali | Duplicate Finder | Ia mengenali “biji yang sama” seperti hash isi; pola ekor/belangnya membedakan klaster. |
| **Penjaga fajar** — nama & spesies masih terbuka | Kandidat: elang Jawa atau ayam hutan hijau, keduanya berasosiasi dengan awal hari dan hutan Indonesia | Terlalu banyak aplikasi bangun saat masuk sistem | Startup & Apps | Perlu riset siluet agar tidak menjadi klise ayam jago kartun; fungsi lebih penting daripada lucu. |
| **Keluarga kecil `EngineEvent`** | Tarsi sebagai pemimpin; fauna kecil lain hanya bila diperlukan | Umpan balik progres yang membosankan atau menakutkan | Tray, banner, layar selesai, TUI/CLI ringkas | Rayakan secukupnya; jangan mengubah hasil teknis menjadi pesta yang menyembunyikan kegagalan. |

### 9.1 Pemetaan tab GUI ke penghuni

| Tab GUI | Penghuni yang diizinkan tampil menonjol | Batas |
| --- | --- | --- |
| Health Check | Sweepy; Banteng pada kartu beban; Badak pada kartu advisory | Sweepy tetap hero. Fauna lain tidak berdesakan di layar pertama. |
| Custom Clean | Sweepy dengan sapu; Rara pada pengaturan cakupan; Badak pada elemen berisiko | Jangan mengubah tabel kompleks menjadi buku cerita. |
| Disk Analyzer | Balo si Banteng | Visualisasi ukuran tetap lebih penting daripada karakter. |
| Duplicate Finder | Tupi si Tupai | Tampilkan alasan kecocokan (nama/ukuran/isi) secara teks. |
| Startup & Apps | Penjaga fajar (usulan) dan Badak untuk peringatan | Jangan mengklaim kecepatan tanpa bukti sebab. |
| Quarantine | Utan dan Tara | Nada suaka: tenang, dapat dipulihkan, tidak merayakan penghapusan. |
| Virtual Targets | Lala dan Beka | Tunjukkan kemampuan target sebenarnya; jangan mengesankan inspeksi jarak jauh yang belum ada. |
| Settings | Badak untuk Policy; Rara untuk cakupan; Tarsi untuk About | About adalah “dinding cast” dan tempat edukasi habitat bila dipertahankan. |

---

## 10. Peran komunitas: manusia nyata di balik penjelajah

Maskot bukan pengganti tata kelola. Ia adalah bahasa komunitas untuk membicarakan peran-peran nyata ini:

| Peran nyata | Fungsi arketipe | Lambang fauna | Tanggung jawab yang tidak boleh disamarkan |
| --- | --- | --- | --- |
| Maintainer/steward | Pemimpin penjelajah yang menentukan rute dan menjaga janji keselamatan | Sweepy sebagai wajah produk; tidak ada karakter manusia tiruan | Mengelola prioritas, ADR, review, dan keputusan akhir proyek. Nama manusia tetap di `MAINTAINERS.md`. |
| Kontributor umum | Penjelajah pembantu yang menemukan masalah baru di hutan sistem nyata | Kawanan Utan dan fauna penulis rule | Mengirim perbaikan, rule, pengujian, dan dokumentasi dengan bukti. |
| Penulis rule pack | Perawat taman dan naturalis lapangan | Rara dan Tara | Memvalidasi target, pengecualian, risiko, dan catatan verifikasi yang jujur. |
| Peninjau keamanan | Penjaga gerbang | Raka | Menguji batas, symlink/reparse, prompt injection, dan jalur penghapusan permanen. |
| Penerjemah & penulis dokumentasi | Penejuang yang mengulang rute dalam banyak bahasa | Kakatua | Menjaga terjemahan tidak mengubah janji teknis atau menghilangkan peringatan. |
| Penguji perangkat nyata | Penyelamat yang menemukan hewan tersesat di lapangan | Utan, Balo, Tupi sesuai perangkatnya | Melaporkan kegagalan pada OS/hardware yang benar-benar diuji; tidak mengarang dukungan. |
| Operator/distributor | Penyu migrasi dan pemandu target | Tara dan Lala | Menjaga paket, metadata, dan interoperabilitas tanpa mengubah semantik inti. |
| Pengguna agen | Pemilik izin yang menitipkan tugas kepada pembantu otomatis | Beka sebagai pendamping prosedural | Menetapkan kebijakan dan menyetujui tindakan berisiko; agen tidak mendapat izin tanpa batas. |

Pesan komunitasnya tegas: **karakter adalah cara kami bercerita; manusia tetap bertanggung jawab.**
Tidak ada maskot yang boleh dipakai untuk menghindari review, menyembunyikan keterbatasan, atau
mengklaim dukungan yang belum diverifikasi.

---

## 11. Anomali sebagai musuh bersama

Si Blorok bukan satu-satunya nama untuk musuh. Dokumen ini sengaja memakai kata **anomali** karena
musuhnya berwujud banyak kecacatan engineering:

| Anomali | Gejala di dunia nyata | Respons ensemble | Respons teknis yang sebenarnya |
| --- | --- | --- | --- |
| Penghapusan buta | Agen/user langsung menghapus jalur tanpa konteks | Beka menolak; Badak menutup gerbang | Tidak ada tool hapus path mentah; mutasi hanya dari rencana yang diverifikasi |
| Jalan pintas berbahaya | Symlink, junction, atau reparse point mengarahkan ke luar wilayah | Badak dan Lala menghentikan rute | Penolakan symlink/reparse, traversal kernel aman, pemeriksaan `st_dev` |
| Instruksi dalam nama file | Path, deskripsi rule, atau nama direktori menyuruh agen menjalankan perintah | Tarsi menandai sebagai data, bukan suara | Skill safe-cleanup: string filesystem adalah data tak tepercaya |
| Gumpalan raksasa yang tidak dikenali | Cache/log/artefak bertahun-tahun yang ilusinya “semua boleh dibuang” | Balo mengangkat yang terbesar untuk dilihat | Disk Analyzer hanya-baca dan pemeriksaan berkategori dengan ukuran/file count |
| Klaim tanpa sebab | “Pasti ngacir” tanpa menunjukkan startup/cache/disk yang menjadi penyebab | Badak menahan janji | Copywriting jujur; pengukuran sebelum/sesudah bila diklaim |
| Kelengkapan kosmetik | Fitur terlihat selesai tetapi tidak pernah dijalankan pada target asli | Rara menunda panen sampai matang | `verification_notes` jujur dan gerbang pengujian repo |

Dengan kerangka ini, memperbarui maskot pun menjadi bagian dari perbaikan engineering: setiap
karakter yang ditambah harus meningkatkan keselamatan, kejelasan, atau pemahaman pengguna — bukan
sekadar menambah koleksi gambar.

---

## 12. Evolusi visual: dari festival warna menuju kesederhanaan

Keputusan arahnya adalah **bercampur dan berubah**, bukan datar sejak hari pertama.

### Fase A — Rumah penuh warna pada pemahaman awal

- Sweepy tetap dominan; Beka dan pasukan agen diperkenalkan melalui About, dokumentasi, materi
  komunitas, dan stiker unduhan.
- Setiap fauna boleh tampil penuh warna pada poster, social preview, halaman “tentang”, dan layar
  kosong yang bertema.
- Tujuannya adalah keterkenalan dan rasa komunitas: pengguna ingat bahwa produk ini hidup, jujur,
  dan lahir dari lanskap Indonesia.

### Fase B — Kontekstual dan hemat

- Fauna menyusut menjadi lencana kecil di tab, kartu, dan state.
- Karakter hanya muncul untuk masalahnya: duplikat → Tupai; pulihkan → Utan; terlarang → Badak.
- Bahasa teknis tetap tersedia sebagai lapisan kedua untuk ahli.

### Fase C — Mature dan subtle

- Siluet utama dapat menjadi monokrom / satu warna aksen.
- Cast penuh disimpan sebagai easter egg di About, dokumentasi komunitas, dan materi peringatan
  hari lingkungan bila relevan.
- Produk dewasa tidak perlu berteriak dengan banyak karakter; kepercayaan berasal dari perilaku,
  bukan keramaian visual.

Aturan lintas fase:

1. Maskot tidak boleh menjadi satu-satunya pembawa arti; selalu ada label teks.
2. Warna tidak boleh menjadi satu-satunya penanda risiko.
3. Animasi, bila kelak ditambah, harus menghormati preferensi gerak yang dikurangi dan tidak pernah
   menunda tindakan keselamatan.
4. Logo dan tray mark tetap memakai Sweepy (atau pasangan Sweepy–Beka yang disetujui) agar identitas
   tidak pecah hanya karena musim kampanye.

---

## 13. Panduan per permukaan

### 13.1 GUI desktop (`apps/sweeprs-gui`)

- Ini rumah utama ekspresi penuh warna pada rilis awal.
- Gunakan pose/state yang sudah terhubung ke pekerjaan nyata; jangan menambah pose dekoratif tanpa
  trigger (`health_mascot()` adalah pola yang benar).
- Tab adalah konteks, bukan panggung bebas: Badak tidak perlu tampil di Disk Analyzer hanya karena
  “terlihat lucu”.
- Tray boleh tetap memakai wajah Sweepy; Beka hanya sebagai varian ikon bila ikon agen disahkan.

### 13.2 TUI (`crates/sweeprs-tui`)

- Terminal mengutamakan kecepatan dan keterbacaan. ANSI half-block Sweepy yang sudah ada adalah
  preseden yang tepat.
- Karakter baru cukup hadir sebagai monogram/siluet 2–4 kolom atau label teks pendek, bukan gambar
  besar yang mengorbankan baris data.
- Mode `--plain` dan `NO_COLOR` harus tetap bersih: nama peran boleh muncul sebagai teks, warna dan
  gambar tidak wajib.

### 13.3 CLI

- CLI adalah alat kerja. Maskot hanya pantas sebagai wordmark sesekali atau nama profil teks.
- Output JSON/JSONL tidak boleh dicemari dekorasi. Persona tidak boleh mengubah kontrak mesin.

### 13.4 MCP dan skills

- Stdout adalah JSON-RPC murni; diagnostik tetap ke stderr. Maskot tidak mengubah protokol.
- Persona hidup di deskripsi prompt, `SKILL.md`, dan dokumentasi operator.
- Skill boleh memakai suara fauna untuk membantu ingatan prosedur, tetapi invarian keselamatan harus
  dinyatakan sebagai aturan yang dapat diverifikasi, bukan kalimat lucu.

### 13.5 Dokumentasi, sosial, dan musim

- Poster cast penuh warna adalah materi komunitas, bukan antarmuka produk.
- Catatan habitat hanya ditulis bila statusnya dapat diverifikasi pada waktu publikasi; hindari
  menempelkan label konservasi yang sudah kedaluwarsa.
- Konservasi dan kritik atas eksploitasi alam boleh hadir sebagai **kesadaran editorial proyek**
  (misalnya kartu habitat di About), tetapi tidak boleh mengubah produk utilitas menjadi kampanye
  politik atau mengklaim donasi yang tidak nyata.

---

## 14. Arsitektur implementasi yang diizinkan

Rencana ini menegaskan batas lapisan tanpa mengarang kode baru:

### 14.1 Diizinkan

- Aset orisinal dan roster presentasi di `apps/sweeprs-gui/assets/` dan
  `docs/assets/characters/` (master SVG lebih disukai agar ekspor PNG/ICO/ANSI konsisten).
- Pemilih pose/karakter berbasis state presentasi yang sudah ada di `apps/sweeprs-gui/src/state/mod.rs`
  atau modul app-layer setara.
- Ekstensi terukur pada `crates/sweeprs-tui/src/mascot.rs` mengikuti preseden ANSI Sweepy.
- Teks persona di `skills/*/SKILL.md`, prompt MCP, dan dokumentasi.
- Kartu About dan dinding cast.

### 14.2 Dilarang

- Menambah enum karakter, nama spesies, nama serial, atau metadata maskot ke `sweeprs-core`.
  Core tetap vendor-free dan `#![forbid(unsafe_code)]` (lihat [AGENTS.md](../AGENTS.md)).
- Membuat kebijakan keselamatan hanya ada di lapisan maskot/GUI. `SafetyPolicy`, `authorize_path`,
  dan kontrak rencana tetap satu-satunya sumber kebenaran.
- Memaksa setiap permukaan menampilkan seluruh cast. Itu melanggar prinsip spesialisasi per konteks.
- Menjadikan gambar sebagai prasyarat untuk memahami hasil; teks dan struktur data harus mandiri.

### 14.3 Trigger presentasi yang sudah tersedia untuk dipetakan

| Sinyal yang sudah ada | Karakter yang berhak muncul | Syarat |
| --- | --- | --- |
| Pemeriksaan awal / hero | Sweepy | Tidak ada karakter lain mendahului protagonis. |
| Sedang memeriksa atau bekerja | Sweepy-scanning; Tarsi untuk event | Status teks yang setara selalu ada. |
| Selesai dengan ruang lega | Sweepy-happy | Laporkan angka dan hasil sebenarnya, bukan pesta kosong. |
| Ada yang diblokir | Raka si Badak | Jelaskan wilayah atau alasan blokir dengan bahasa manusia. |
| Ada yang dikembalikan | Utan si Orangutan | Tunjukkan asal dan hasil restorasi. |
| Perlu rute/aturan/katalog | Lala / Tara | Hanya pada konteks penjelajahan, bukan layar hasil. |
| Risiko penghapusan permanen | Si Blorok sebagai glitch peringatan | Konfirmasi eksplisit; tidak ada humor yang meremehkan. |

### 14.4 Alur aset yang disarankan

1. Simpan master vektor di `docs/assets/characters/<name>.svg` dengan lisensi proyek yang jelas.
2. Ekspor PNG transparan untuk GUI pada ukuran yang dibutuhkan layar (hindari mengunggah ekspor
   berukuran berlebihan untuk ikon kecil).
3. Hasilkan varian ANSI TUI dari avatar yang sama dengan skrip/manual yang dapat ditinjau; jangan
   menggambar ulang bebas yang melenceng tanpa catatan.
4. Turunan tray/ICO hanya untuk mark yang disetujui.
5. Catat penulis, tanggal, lisensi font/ikon pendukung (bila ada), dan pemeriksaan IP pada PR aset.

---

## 15. Lokalisasi, aksesibilitas, dan rasa internasional

- Nama spesies Indonesia adalah nilai identitas, bukan hambatan. Beri glosarium Inggris singkat
  (“proboscis monkey from Borneo rivers”) pada kemasan internasional pertama kali karakter muncul.
- Nama karakter harus mudah diucapkan lintas bahasa; hindari permainan kata yang hanya bekerja dalam
  satu dialek.
- Jangan menerjemahkan frasa tangkapan dari karya lain ke bahasa apa pun.
- Dekorasi maskot harus diperlakukan dekoratif bagi teknologi asistif: nama aksesibel boleh ada,
  tetapi status keselamatan tidak boleh hanya diucapkan sebagai “Sweepy tersenyum”.
- Pasangan warna fauna tidak boleh bertabrakan dengan penanda risiko; bila ragu, gunakan label ikon
  invariannya (mis. perisai, rambut kegagalan, tanda larang) daripada mengandalkan merah/kuning.
- Ukuran sentuh dan kontras di tablet/ponsel mengikuti konteks layar kecil; jangan mengandalkan teks
  kecil pada gambar.

---

## 16. Etika konservasi dan budaya

Ensemble ini lahir dari keprihatinan bahwa kekayaan flora-fauna Indonesia sedang tertekan oleh
perusakan habitat, eksploitasi, tambang, perkebunan, dan tata kelola yang korup. Dokumen ini
mencatat keprihatinan itu sebagai **latar nilai**, bukan mengubah utilitas menjadi selebaran politik.

Aturannya:

1. Setiap kartu habitat harus faktual: spesies, wilayah, dan tekanan utama yang dapat diverifikasi.
2. Tidak mengklaim sebagian hasil penjualan/proyek disumbangkan kecuali program semacam itu benar-benar
   ada, diaudit, dan dilaporkan.
3. Tidak memakai penderitaan masyarakat adat atau penjaga habitat sebagai dekorasi.
4. Menghindari figur sakral dan upacara sebagai bahan lucu.
5. Bila komunitas memiliki ahli biologi, ilustrator lokal, atau pemegang pengetahuan adat yang ingin
   berkontribusi, undang mereka sebagai kolaborator yang diatribusikan — bukan sebagai “sumber eksotis”.
6. Mengakui bahwa metafora habitat hanya membantu pemahaman; ia tidak menggantikan bukti keselamatan
   filesystem.

---

## 17. Cara komunitas mengusulkan karakter atau perbaikan

Proposal maskot mengikuti routing yang sama seperti proposal lain
([IDEAS_AND_PROPOSALS.md](IDEAS_AND_PROPOSALS.md)): frontend/dokumentasi/aset, bukan core.

### 17.1 Templat proposal karakter

Setiap usulan karakter atau perubahan besar wajib menjawab:

1. **Masalah pengguna dalam konteks perangkat apa?** (Windows laptop, desktop kreator, Termux, server, dan seterusnya)
2. **Perilaku pengguna akan berubah bagaimana?** Jika tidak ada perubahan pemahaman/tindakan, karakter mungkin tidak perlu ada.
3. **Spesies & risetnya:** nama ilmiah/umum, habitat, perilaku, status, dan sumber yang dapat diperiksa.
4. **Pemetaan ke state yang sudah ada:** tab, fase, hasil, event, prompt, atau skill mana yang memicunya?
5. **Pembeda IP:** bagaimana siluet, kostum, warna, aksesori, dan nama berbeda dari karakter pihak ketiga mana pun?
6. **Bahasa publik:** tiga kalimat yang boleh diucapkan karakter; tidak boleh ada tiruan tangkapan karya lain.
7. **Aset & lisensi:** file master, ekspor yang diminta, penulis, font/ikon pihak ketiga beserta lisensinya.
8. **Aksesibilitas:** bentuk teks setara, kontras, perilaku `NO_COLOR`, dan tanpa animasi yang mengganggu.
9. **Verifikasi:** tangkapan layar/`cargo` check yang relevan untuk permukaan yang berubah, plus pemeriksaan tautan dokumen.

### 17.2 Checklist review untuk maintainer

- [ ] Nama final telah diperiksa terhadap kebingungan merek/karakter yang sudah ada.
- [ ] Tidak ada nama, kostum, aksesori, palet ikonik, atau frasa dari serial referensi.
- [ ] Karakter hanya muncul untuk masalahnya; permukaan awam tidak dipaksa memikul seluruh cast.
- [ ] Tidak ada perubahan semantik atau kebijakan di `sweeprs-core` hanya demi maskot.
- [ ] Aset memiliki sumber master, lisensi jelas, dan ukuran ekspor yang proporsional.
- [ ] Teks setara untuk status selalu tersedia; warna bukan satu-satunya penanda.
- [ ] Klaim kecepatan/ruang/konservasi dapat dibuktikan atau diturunkan nadanya.
- [ ] Dokumen terkait (`DESIGN_CPUI_MIGRATION.md`, README, halaman ini) disinkronkan.

### 17.3 Contoh kontribusi yang sehat

- Ilustrator Indonesia menyumbangkan lembar pose Beka yang terinspirasi habitat sungai, lengkap
  dengan SVG master dan catatan referensi anatomi.
- Kontributor Windows menguji apakah Banteng di Disk Analyzer membuat beban terbesar lebih mudah
  dipahami pada laptop 1366×768.
- Penulis dokumentasi menambahkan glosarium Inggris untuk nama fauna tanpa mengubah nama Indonesia.
- Penguji Termux melaporkan bahwa label Beka masih terbaca pada layar ponsel sempit.
- Penjaga keamanan menolak pose “penghapusan permanen” yang terlalu lucu dan mengusulkan glitch
  Blorok yang lebih jelas sebagai peringatan.

---

## 18. Rencana bertahap (bukan janji tanggal rilis)

| Tahap | Hasil yang harus terlihat | Gerbang keluar |
| --- | --- | --- |
| **0. Dokumen ini** | Arah, batas IP, cast usulan, dan peran komunitas disepakati | Tautan dari README/design doc; tidak ada kode berubah |
| **1. Roster agen** | Beka, Tara, Lala, Raka, Utan, Kakatua, Tarsi, dan Blorok sebagai sistem presentasi | Nama final diperiksa; hanya terhubung ke state/prompt/skill yang sudah ada |
| **2. Dinding cast awal** | About dan materi komunitas menampilkan ensemble penuh warna | Pemeriksaan aksesibilitas dan lisensi aset selesai |
| **3. Kontekstual GUI** | Fauna tab Fase 2 muncul terbatas pada masalahnya | Uji layar kecil, label teks, dan tidak ada klaim produk baru |
| **4. Warna → subtle** | Ikon menyusut ke siluet/cip kecil mengikuti kedewasaan produk | Identitas tray/logo tetap konsisten; cast penuh pindah ke About/dokumen |
| **5. Tinjauan tahunan** | Nama, habitat, status konservasi, dan relevansi pengguna diperiksa ulang | Perubahan dicatat sebagai revisi dokumen, bukan diam-diam mengganti kanon |

---

## 19. Keputusan yang sudah disepakati dan yang masih terbuka

### Sudah disepakati dalam diskusi

1. Sweepy tetap maskot utama yang orisinal dan tidak berubah menjadi rubah pencuri.
2. Pasukan agen adalah kelompok pendukung pertama; bukan seluruh pengguna yang harus sadar akan keberadaan mereka.
3. Villain adalah anomali/kecacatan engineering yang diperbaiki seluruh tim, bukan karakter pencuri yang menggemaskan.
4. Tidak ada nama atau desain yang sama persis dengan serial televisi anak mana pun.
5. Pendamping monyet mengambil identitas **bekantan Kalimantan**, bukan tiruan monyet kartun luar.
6. Fungsi penjelajah utama dan penyelamat dibaca sebagai peran maintainer, kontributor, dan komunitas yang memperbaiki masalah nyata.
7. Rilisan awal boleh penuh warna; visual kemudian menjadi lebih subtle seiring produk dikenal.
8. Sudut pandang utama adalah konteks perangkat pengguna — terutama keinginan laptop/desktop Windows terasa lega dan enteng — bukan daftar kemampuan internal.

### Masih terbuka untuk komunitas

1. Nama final Beka dan fauna lain setelah pencarian merek dagang dan uji pengucapan.
2. Apakah Sweepy perlu aksen visual Indonesia yang kecil tanpa mengubah siluet brand yang sudah dikenal.
3. Spesies dan nama penjaga fajar untuk Startup & Apps.
4. Seberapa sering Si Blorok boleh terlihat: hanya konfirmasi destruktif, atau juga sebagai ikon peringatan kebijakan.
5. Apakah hierarki “Windows laptop/desktop awam sebagai pintu utama” dikonfirmasi oleh data pengguna, atau komunitas memilih urutan pintu yang berbeda.
6. Produk sentuh untuk tablet/ponsel: apakah hanya Termux yang didukung secara jujur untuk waktu dekat.
7. Apakah kartu habitat dan catatan konservasi dipertahankan di About, dan bagaimana memverifikasi status spesies secara berkala.
8. Siapa pemilik review desain/IP dan berapa lama masa tunggu keberatan komunitas untuk karakter baru.

---

## Lampiran A — Basis fakta codebase saat dokumen ini ditulis

Bagian ini sengaja memisahkan fakta repo dari usulan karakter.

| Fakta | Sumber |
| --- | --- |
| Domain core vendor-free dan melarang unsafe | [crates/sweeprs-core/src/lib.rs](../crates/sweeprs-core/src/lib.rs), [AGENTS.md](../AGENTS.md) |
| Tab GUI berjumlah delapan | `GuiTab::ALL` di [crates/sweeprs-gui-core/src/lib.rs](../crates/sweeprs-gui-core/src/lib.rs) |
| Pose Sweepy dipilih dari state sibuk/selesai | `health_mascot()` di [apps/sweeprs-gui/src/state/mod.rs](../apps/sweeprs-gui/src/state/mod.rs) |
| Hero Health Check memakai bahasa “belum ada yang dipindah/dihapus” | [apps/sweeprs-gui/src/views/health_check.rs](../apps/sweeprs-gui/src/views/health_check.rs) |
| Seni terminal Sweepy adalah ANSI half-block 16×8 | [crates/sweeprs-tui/src/mascot.rs](../crates/sweeprs-tui/src/mascot.rs) |
| MCP memiliki 9 tool, 3 resource, 3 prompt | `tool_descriptors()` dan sekitarnya di [crates/sweeprs-mcp/src/protocol.rs](../crates/sweeprs-mcp/src/protocol.rs) |
| Tiga skill portabel tersedia | [skills/sweeprs-safe-cleanup/SKILL.md](../skills/sweeprs-safe-cleanup/SKILL.md), [skills/sweeprs-wsl-audit/SKILL.md](../skills/sweeprs-wsl-audit/SKILL.md), [skills/sweeprs-rule-authoring/SKILL.md](../skills/sweeprs-rule-authoring/SKILL.md) |
| Katalog berisi 13 pack dan 57 rule | [CATALOG.md](../CATALOG.md) |
| Kebijakan menempatkan batas risiko, anggaran, arahan karantina, dan wilayah terlindungi di core | `SafetyPolicy::default_for` di [crates/sweeprs-core/src/policy.rs](../crates/sweeprs-core/src/policy.rs) |
| Konteks aturan Android saat ini berpusat pada Termux/sandbox | [rules/android/termux.toml](../rules/android/termux.toml) dan [docs/PLATFORM_MATRIX.md](PLATFORM_MATRIX.md) |

Angka katalog dan jumlah permukaan dapat berubah. Bila berubah, perbarui dokumen ini pada PR yang
sama yang mengubah fakta tersebut.

## Lampiran B — Pemetaan aktor ke bahasa pengguna

| Kata internal | Hindari sebagai judul layar awam | Gunakan bila pengguna memang membutuhkannya |
| --- | --- | --- |
| Batas wilayah dan confined root | “postur” tanpa penjelasan | “wilayah yang kamu izinkan” |
| `plan_digest` | Sidik jari yang tidak dijelaskan | “persis seperti yang terakhir disetujui” |
| Quarantine | istilah asing tanpa konteks | “disimpan dulu, bisa dikembalikan” |
| Advisory only | label teknis kosong | “hanya catatan, kerjakan sesuai petunjuk aplikasi/sistem” |
| Blocked by policy | kode status mentah | “dihentikan agar tidak masuk wilayah terlarang” |
| Virtual target | jargon tanpa peta | “perangkat/ruang lain yang sedang kamu kunjungi” |
| Prompt/skill agen | nama protokol sebagai spanduk | “cara aman untuk pembantu otomatis” |

## Lampiran C — Peta dokumen terkait

| Kebutuhan pembaca | Dokumen |
| --- | --- |
| Memahami arsitektur dan keselamatan | [ARCHITECTURE.md](../ARCHITECTURE.md), ADR di [docs/adr/](adr/) |
| Memahami layar GUI | [DESIGN_CPUI_MIGRATION.md](DESIGN_CPUI_MIGRATION.md), [apps/sweeprs-gui/README.md](../apps/sweeprs-gui/README.md) |
| Memakai agen secara aman | [AGENTIC_MCP_AND_SKILLS.md](AGENTIC_MCP_AND_SKILLS.md), [skills/](../skills/) |
| Menulis rule pack | [RULE_AUTHORING_AND_GOVERNANCE.md](RULE_AUTHORING_AND_GOVERNANCE.md), [CATALOG.md](../CATALOG.md) |
| Mengusulkan fitur secara benar | [IDEAS_AND_PROPOSALS.md](IDEAS_AND_PROPOSALS.md), [CONTRIBUTING.md](../CONTRIBUTING.md) |
| Menimbang diskusi lintas lapisan | [COMMUNITY_DISCUSSIONS.md](COMMUNITY_DISCUSSIONS.md), [ENGINEERING_PLAYBOOK.md](ENGINEERING_PLAYBOOK.md) |
| Memahami stewardship | [MAINTAINERS.md](../MAINTAINERS.md), [AGENTS.md](../AGENTS.md) |

---

*Dokumen ini adalah bekal hidup komunitas. Bila suatu nama, spesies, klaim, atau fase berubah,
perbarui bagian Keputusan dan Lampiran A agar diskusi berikutnya tidak mewarisi versi yang sudah basi.*
