# AI Security SIEM — Prototipe 5 Lapis

Aplikasi Streamlit untuk simulasi end-to-end deteksi intrusi jaringan: telemetri
aliran, pra-pemrosesan, inferensi AI, pelaporan SIEM/MITRE ATT&CK, dan respons
SOAR. Alur utama berjalan di GUI: **Simulasi**, **Pelatihan**, dan **Log &
Monitoring**. Dashboard root menampilkan ringkasan dan status runtime.

> Catatan scope: prototipe ini memakai aliran jaringan sintetis. Adapter
> PCAP/NetFlow/Zeek/Suricata/Filebeat untuk ingestion data nyata belum
> dihubungkan secara default. Lihat [Keterbatasan](#keterbatasan).

## Cara menjalankan

Proyek diuji dengan Windows PowerShell 5.1 dan Python 3.10. Gunakan venv proyek;
Python global di mesin ini belum lengkap untuk `fastapi`.

```powershell
cd E:\cyber_tugas_4

.\venv\Scripts\python.exe -m pip install -r requirements.txt
.\venv\Scripts\streamlit.exe run app.py
```

Buka `http://localhost:8501`. Jika venv belum ada:

```powershell
cd E:\cyber_tugas_4
python -m venv venv
.\venv\Scripts\python.exe -m pip install --upgrade pip
.\venv\Scripts\python.exe -m pip install -r requirements.txt
.\venv\Scripts\streamlit.exe run app.py
```

PowerShell 5.1 tidak mendukung `&&`; jalankan perintah secara terpisah.

Mode default **Simulasi** adalah `local (in-process)`: model dan logika SOAR
dijalankan di proses Streamlit. Layer 3/5 tidak perlu dijalankan untuk demo
utama. Mode HTTP hanya bila keduanya berjalan:

```powershell
# Terminal 1
.\venv\Scripts\uvicorn.exe layer3_ai_api:app --host 127.0.0.1 --port 8017

# Terminal 2
.\venv\Scripts\uvicorn.exe layer5_soar:app --host 127.0.0.1 --port 8015
```

Lalu pilih **http (Layer 3/5 API)** pada halaman Simulasi. Layer 3 di port
8017 menyediakan `/health`, `/model`, `/predict`, dan `/stats`; Layer 5 di port
8015 menyediakan `/soar/respond`, `/health`, dan `/stats`.

Perintah CLI opsional:

```powershell
# Latih model final: 600/class + 150 sampel evasion, test 20%, seed 42
.\venv\Scripts\python.exe train_model.py --per-class 600 --test-size 0.20 --seed 42 --include-evasion

# Simulasi CLI lokal, 100 aliran evaluasi + whitelist, dengan reset log
.\venv\Scripts\python.exe layer1_2_stream.py --benign 40 --scan 25 --brute 25 --evasion 10 --mode local --seed 42 --reset
```

## Halaman dan fitur

- **Dashboard (`app.py`)**: ringkasan KPI, grafik, log terbaru, metrik pelatihan
  terakhir, dan status runtime.
- **Simulasi (`pages/1_Simulasi.py`)**: konfigurasi jumlah per skenario, seed,
  backend, delay per aliran, dan reset log. Menampilkan metrik biner/multi-kelas,
  metrik per skenario, aksi SOAR, uji whitelist, detail aliran, dan tombol
  **Ekspor Log & Report**.
- **Pelatihan (`pages/2_Pelatihan.py`)**: generate dataset sintetis, latih
  Random Forest, evaluasi, simpan `model.joblib`/`model_metrics.json`, dan
  unduh metrics JSON. Opsi **Include EVASION_SLOW_RATE in training (label
  Brute Force)** menambah sampel evasion ke kelas Brute Force.
- **Log & Monitoring (`pages/3_Log_Sumber.py`)**: baca `alerts.jsonl`, filter
  prediction/SOAR action/IP, unduh filtered CSV dan semua JSON, detail alert +
  XAI, log blokir, metrik pelatihan terakhir, dan reset runtime dengan
  konfirmasi.

Halaman rekaman video dan pembuatan MP4 sengaja dihapus. Tidak ada fitur
generate video. Ekspor laporan tidak menghasilkan PDF; laporan HTML mandiri
diprint lewat browsernya bila diperlukan.

## Arsitektur 5 lapis

1. **Telemetri / sumber data**: generator aliran sintetis di `common.make_flow`
   dan `common.simulate`, atau CLI `layer1_2_stream.py`. Aliran memiliki
   `src_ip`, `dst_ip`, `dst_port`, durasi, paket/detik, flag SYN, panjang packet
   rata-rata, dan percobaan login gagal.
2. **Ingestion / pra-pemrosesan**: aliran divalidasi dan dipetakan ke 5 fitur
   model: `flow_duration`, `flow_packets_s`, `syn_flag_count`,
   `pkt_len_mean`, `failed_login_attempts`. Label: `BENIGN` (0),
   `PORT_SCAN` (1), `BRUTE_FORCE` (2). `EVASION_SLOW_RATE` adalah skenario brute
   force lambat; label true-nya Brute Force.
3. **Inference AI**: `layer3_ai_api.py` (FastAPI) dan `common.predict_bundle`
   memakai `RandomForestClassifier` dengan 100 tree, `max_depth=8`,
   `class_weight="balanced"`, `n_jobs=-1`. Model dilatih pada 3 kelas; hasil
   mencakup prediksi, skor ancam, latensi, dan fitur penting XAI. Endpoint
   `/predict` menerima satu aliran; `/health`, `/model`, dan `/stats` untuk
   kesehatan/model/statistik.
4. **SIEM / MITRE ATT&CK**: alert disimpan per baris di `alerts.jsonl` dengan
   metadata aliran, inferensi, MITRE, aksi SOAR, dan MTTR. Pemetaan saat ini:
   Port Scanning -> Discovery/T1046, Brute Force -> Credential Access/T1110;
   BENIGN -> `None`. Halaman Log & Monitoring dan dashboard menampilkan alert,
   filter, detail, dan XAI. Ini repositori log lokal, bukan engine SIEM/
   forwarder produksi.
5. **SOAR**: `layer5_soar.py` dan `common.decide_soar` menerapkan respons
   bergradual: `LOG_ONLY_BENIGN`/`LOG_ONLY_LOW_RISK`, `ESCALATE_TO_ANALYST
(Human-in-the-Loop)` untuk skor menengah, `AUTO_BLOCK_IP (...)` untuk skor
   tinggi, `ALREADY_BLOCKED_IP` untuk IP yang sudah diblokir, dan
   `ALLOWED_WHITELISTED` untuk IP whitelist. Ambang: SOAR dipanggil dari skor
   0.40; eskalasi 0.50; blokir 0.80. `AUTO_BLOCK_IP` hanya menulis
   `blocked_ips.log` dan menandai IP; tidak ada enforecement firewall/kernel
   nyata. Whitelist: `127.0.0.1`, `192.168.1.1`, `10.0.0.1`.

## Model, dataset, dan pelatihan

- Dataset sintetis: 600 per kelas + 150 sampel `EVASION_SLOW_RATE` ketika
  `--include-evasion` dipakai; sampel evasion diberi label Brute Force. Model
  final memiliki 3 kelas, bukan kelas evasion terpisah.
- Split default: 80/20, seed 42, `n_per_class=600`. Dataset final: 1950 baris,
  1560 train, 390 test; distribusi 600 BENIGN, 600 PORT_SCAN, 750 Brute Force.
- `train_model.py` dan halaman Pelatihan menyimpan `model.joblib` dan
  `model_metrics.json`. Retraining menimpa keduanya; simpan cadangan bila
  perlu.
- Model final saat ini: akurasi multi-kelas 99.7436%; binary TP 269, TN 120,
  FP 0, FN 1; precision 100%, recall 99.6296%, F1 99.8145%, FPR 0%. Per kelas:
  BENIGN precision/recall/F1 99.1736%/100%/99.5851% (support 120); Port Scanning
  100%/100%/100% (120); Brute Force 100%/99.3333%/99.6656% (150).

## Skenario uji dan hasil akhir

Run final halaman Simulasi: 40 BENIGN, 25 PORT_SCAN, 25 BRUTE_FORCE, 10
EVASION_SLOW_RATE; seed 42; delay 0; backend local; reset log. Hasil: 100 aliran
evaluasi + 1 uji whitelist = 101 baris hasil; metrik evaluasi 100/60/40.

| Metrik                  |                                                                Hasil |
| ----------------------- | -------------------------------------------------------------------: |
| Total evaluasi          |                                                                  100 |
| Serangan / benign       |                                                              60 / 40 |
| TP / TN / FP / FN       |                                                      60 / 40 / 0 / 0 |
| Precision / Recall / F1 |                                                   100% / 100% / 100% |
| FPR / Akurasi           |                                                            0% / 100% |
| IP terblokir            |                 3 (`198.51.100.77`, `198.51.100.99`, `203.0.113.45`) |
| Whitelist 192.168.1.1   |           `ALLOWED_WHITELISTED`; prediksi Port Scanning, score 1.000 |
| Deteksi per skenario    | PORT_SCAN 25/25; BRUTE_FORCE 25/25; EVASION 10/10; BENIGN 0 serangan |

Log runtime akhir: 101 baris `alerts.jsonl` (100 simulasi + whitelist); 61
prediksi non-BENIGN termasuk whitelist. Rata-rata latensi inferensi (MTTD
definisi aplikasi) 58.359 ms untuk semua alert dan 58.309 ms untuk alert
positif. Rata-rata MTTR di dashboard sekitar 0.19 ms (rata-rata nilai MTTR > 0;
ada outlier); rata-rata MTTR semua/positif termasuk nol 0.0482/0.0797 ms.
`E2E` per aliran tersedia di `simulation_result.json` dan
`simulation_flows.csv`; agregasi E2E tidak disimpan di `alerts.jsonl`.

Perbandingan penting: model tanpa `--include-evasion` sebelumnya kehilangan 5
aliran evasion pada run 100 aliran. Model final dengan evasion training
menangkap 10/10 evasion pada benchmark sintetis ini. Angka 100% masih
benchmark sintetis dan bukan jaminan di jaringan nyata.

Preset **~7 menit** (800 BENIGN, 200 PORT_SCAN, 150 BRUTE_FORCE, 50
EVASION_SLOW_RATE, delay 250 ms) tersedia di halaman Simulasi; estimasi simulasi
sekitar 5 menit. Preset itu belum dijalankan ulang sebagai angka final dan
tidak digabung ke metrik di atas.

## Ekspor Log & Report

Setelah simulasi selesai, buka **Ekspor Log & Report** pada halaman Simulasi
dan klik **Unduh ZIP: Laporan + Log**. ZIP berisi:

- `report.html` — laporan mandiri (tanpa asset eksternal) berisi ringkasan,
  metrik biner/multi-kelas, matriks keputusan, per skenario, aksi SOAR, IP
  terblokir, uji whitelist, dan log aliran. Gunakan tombol **Cetak** bila
  ingin mencetak.
- `simulation_flows.csv` — semua baris aliran hasil simulasi (termasuk whitelist).
- `simulation_result.json` — hasil lengkap termasuk metrik, konfigurasi, model,
  SOAR, whitelist, dan blocked IPs.
- `alerts.jsonl` — log runtime `alerts.jsonl`. Jika simulasi tidak direset, log
  ini bisa memuat entri run sebelumnya; laporan menampilkan catatan jumlah.
- `blocked_ips.log` — log blokir SOAR.
- `README.txt` — daftar isi arsip.

PDF tidak dihasilkan oleh aplikasi. Tidak ada file video/MP4 dalam proyek.
Halaman **Log & Monitoring** juga menawarkan filtered CSV dan semua JSON;
dashboard menyediakan `filtered_alerts.csv`. Untuk arsip bersih, centang
**Reset alerts.jsonl dan blocked_ips.log sebelum simulasi** sebelum run.

## Keterbatasan

- Data dan skenario sintetis; tidak ada pengujian pada trafik jaringan nyata.
- Layer 1/2 default adalah generator sintetis. Adapter PCAP/NetFlow/Zeek/
  Suricata/Filebeat belum dihubungkan; untuk data nyata tambahkan ingestion
  sebelum inference.
- Model 3 kelas; evasion bukan kelas terpisah dan diberi label Brute Force.
  Tanpa retraining `--include-evasion`, deteksi evasion dapat menurun.
- MITRE ATT&CK hanya pemetaan terbatas untuk dua kelas serangan; bukan coverage
  lengkap ATT&CK.
- SOAR bersifat simulasi. `AUTO_BLOCK_IP` hanya menulis log/menandai IP;
  tidak mengubah firewall, iptables, cloud security group, atau perangkat lain.
  `ESCALATE_TO_ANALYST` hanya label aksi; belum ada queue tiket/playbook/HITL
  yang tersimpan.
- MTTD di aplikasi adalah latensi inferensi AI, dan MTTR adalah latensi respons
  SOAR, bukan time-to-detect/time-to-respond dari arus lalu lintas penuh.
  E2E per aliran tersedia di hasil/CSV, tetapi agregasi E2E tidak disimpan di
  `alerts.jsonl`.
- Latensi bergantung mesin dan mode (local vs HTTP). Mode HTTP memerlukan
  Layer 3/5 dan jaringan lokal yang stabil.
- `reset`/tombol reset menghapus `alerts.jsonl`, `blocked_ips.log`, dan
  `simulation_summary.json`, tetapi tidak menghapus `model.joblib`.
  Retraining menimpa model/metrics.
- Aplikasi ini prototipe pembelajaran/demo; tidak ada autentikasi, enkripsi
  transport, secret management, hardening produksi, atau jaminan ketersediaan.
- Angka 100% pada benchmark sintetis optimistis; gunakan untuk demonstrasi
  alur, bukan untuk klaim deteksi produksi.

## File utama

- `app.py` — dashboard root dan navigasi halaman 1–3.
- `pages/1_Simulasi.py` — simulasi, metrik, detail, ekspor.
- `pages/2_Pelatihan.py` — pelatihan/evaluasi model.
- `pages/3_Log_Sumber.py` — alert, filter, log blokir, reset.
- `common.py` — konstanta, jalur, prediksi, simulasi, alert, SOAR, metrik.
- `train_model.py` — pipeline pelatihan CLI.
- `layer1_2_stream.py` — simulasi CLI Layer 1–2 ke Layer 3/5.
- `layer3_ai_api.py` — FastAPI inference.
- `layer4_dashboard.py` / `dashboard_view.py` — dashboard.
- `layer5_soar.py` — FastAPI SOAR.
- `report_export.py` — generator laporan HTML dan ZIP.
- `ui_utils.py` — tampilan/tabel/download bantu.
- `model.joblib`, `model_metrics.json`, `alerts.jsonl`,
  `blocked_ips.log`, `simulation_summary.json` — state runtime akhir.
- `requirements.txt` — dependensi Python.
