# ndpi_pcap_logger

以 [nDPI](https://github.com/ntop/nDPI) 為基礎的封包解析工具，可讀取 pcap 檔案或即時擷取網卡流量，
並將每個封包的流量資訊（含應用層協定辨識結果）輸出為 CSV 格式，方便後續分析。

## 目錄

- [先決條件](#先決條件)
- [安裝 nDPI](#安裝-ndpi)
- [編譯本專案](#編譯本專案)
- [使用說明](#使用說明)
- [輸出格式](#輸出格式)

## 先決條件

- Linux 環境（本說明以 Ubuntu / Debian 為例）
- 具備 `sudo` 權限（即時擷取網卡封包時需要）
- 相關套件依賴，詳見下方 [nDPI 官方文件](https://github.com/ntop/nDPI/tree/dev)

## 安裝 nDPI

### 1. 安裝相依套件

```bash
sudo apt update
sudo apt install -y \
  build-essential git pkg-config \
  autoconf automake libtool gettext flex bison \
  libpcap-dev libjson-c-dev libnuma-dev libpcre2-dev \
  libmaxminddb-dev librrd-dev
```

### 2. 編譯並安裝 nDPI

```bash
git clone https://github.com/ntop/nDPI.git
cd nDPI

./autogen.sh && ./configure --with-only-libndpi
make -j$(nproc)
sudo make install
sudo ldconfig
```

## 編譯本專案

在完成 nDPI 安裝後，於本專案根目錄執行：

```bash
make
```

## 使用說明

```
Usage:
  即時擷取 : sudo ./ndpi_pcap_logger -i <interface> -o <output.csv>
  讀取檔案 : ./ndpi_pcap_logger -r <file.pcap> -o <output.csv>
```

### 參數選項

| 選項 | 說明 | 預設值 |
| --- | --- | --- |
| `-i <interface>` | 從指定網卡即時擷取封包（例如 `eth0`、`any`） | - |
| `-r <file.pcap>` | 讀取指定的 pcap 檔案 | - |
| `-o <output.csv>` | CSV 輸出檔案路徑 | `output.csv` |
| `-f <filter>` | BPF 過濾條件 | `"ip and (tcp or udp)"` |

### 範例

**1. 讀取 pcap 檔案**

```bash
./ndpi_pcap_logger -r sample.pcap -o result.csv
```

**2. 即時擷取網卡封包**

先以 `ip link` 查詢可用網卡名稱，再執行擷取：

```bash
ip link
sudo ./ndpi_pcap_logger -i eth0 -o result.csv
```

或指定其他網卡：

```bash
sudo ./ndpi_pcap_logger -i wlan0 -o result.csv
```

**3. 指定 BPF 過濾條件**

```bash
sudo ./ndpi_pcap_logger -i eth0 -o result.csv -f "ip and tcp"
```

## 輸出格式

輸出的 CSV 檔案包含以下欄位：

| 欄位 | 說明 |
| --- | --- |
| `packet_no` | 封包序號 |
| `time_ms` | 時間戳記（毫秒） |
| `flow_id` | 所屬流量（flow）識別碼 |
| `src_ip` / `src_port` | 來源 IP 位址與埠號 |
| `dst_ip` / `dst_port` | 目的 IP 位址與埠號 |
| `l4_proto` | 第四層協定（TCP / UDP） |
| `packet_len` | 封包長度 |
| `flow_packets` | 該流量累計封包數 |
| `flow_bytes` | 該流量累計位元組數 |
| `master_protocol` | nDPI 辨識之主要協定 |
| `app_protocol` | nDPI 辨識之應用層協定 |
| `category` | 流量分類 |