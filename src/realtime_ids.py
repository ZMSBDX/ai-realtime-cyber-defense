import os
import glob
import subprocess
import shlex
import time
import getpass
from datetime import datetime
import pandas as pd
import numpy as np
import joblib

# =============================================================================

# 1. YAPILANDIRMA

# =============================================================================

BASE_DIR = "/home/ununtu/Desktop/bitirme_projesi"

PCAP_DIR = os.path.join(BASE_DIR, "pcaps")

CSV_DIR = os.path.join(BASE_DIR, "csv")

REPORT_DIR = os.path.join(BASE_DIR, "reports")

CIC_BIN_DIR = os.path.join(BASE_DIR, "tools", "CICFlowMeter_dist", "CICFlowMeter-4.0", "bin")

MODEL_DIR = os.path.join(BASE_DIR, "Models", "13Gemini")

MODEL_FILES = {

    "MODEL": "final_ids_model_robust_v2.joblib",

    "SCALER": "scaler_final.joblib",

    "CLASSES": "class_names.joblib"

}

GOLDEN_FEATURES = [

    "Dst Port", "Protocol", "Tot Fwd Pkts", "Tot Bwd Pkts",

    "TotLen Fwd Pkts", "TotLen Bwd Pkts", "Fwd Header Len",

    "Bwd Header Len", "Fwd Seg Size Min", "Fwd Pkt Len Mean",

    "Bwd Pkt Len Mean", "Pkt Len Mean", "Down/Up Ratio"

]

# Engellenen IP'leri takip etmek için set

blocked_ips = set()

for d in [PCAP_DIR, CSV_DIR, REPORT_DIR]:
    os.makedirs(d, exist_ok=True)


# =============================================================================

# 2. YARDIMCI FONKSİYONLAR

# =============================================================================


def run_command(cmd, sudo_pass=None, cwd=None):
    """Komutları çalıştırır."""

    if isinstance(cmd, str):

        cmd_list = shlex.split(cmd)

    else:

        cmd_list = cmd

    if sudo_pass:

        p = subprocess.run(["sudo", "-S"] + cmd_list, input=sudo_pass + "\n",

                           cwd=cwd, capture_output=True, text=True)

    else:

        p = subprocess.run(cmd_list, cwd=cwd, capture_output=True, text=True)

    return p


def pick_iface():
    """(YENİ) Aktif ağ arayüzünü otomatik bulur."""

    try:

        out = subprocess.run(["ip", "-br", "a"], capture_output=True, text=True).stdout

        for line in out.splitlines():

            parts = line.split()

            if len(parts) >= 2:

                iface, state = parts[0], parts[1]

                # Loopback olmayan ve UP (aktif) olanı seç

                if iface != "lo" and "UP" in state.upper():
                    return iface

    except Exception as e:

        print(f"Arayüz bulma hatası: {e}")

    return None


def block_ip(ip, sudo_pass):
    """Saldırgan IP'yi iptables ile engeller."""

    if ip in blocked_ips:
        return

    print(f" [IPS] Saldırgan Tespit Edildi! Engelleniyor: {ip}")

    cmd = f"iptables -A INPUT -s {ip} -j DROP"

    result = run_command(cmd, sudo_pass=sudo_pass)

    if result.returncode == 0:

        blocked_ips.add(ip)

        print(f" {ip} başarıyla engellendi.")

    else:

        print(f" Engelleme hatası: {result.stderr}")


def get_cfm_executable():
    cfm_path = os.path.join(CIC_BIN_DIR, "cfm")

    if os.path.exists(cfm_path):
        os.chmod(cfm_path, 0o755)

        return cfm_path

    raise FileNotFoundError("CICFlowMeter yolu hatalı!")


# =============================================================================

# 3. ANALİZ VE RAPORLAMA MOTORU

# =============================================================================


def process_and_analyze(csv_path, sudo_pass):
    """CSV verisini okur, tahmin yapar, raporlar ve engeller."""

    try:

        # Modelleri yükle

        clf = joblib.load(os.path.join(MODEL_DIR, MODEL_FILES["MODEL"]))

        scaler = joblib.load(os.path.join(MODEL_DIR, MODEL_FILES["SCALER"]))

        class_names = joblib.load(os.path.join(MODEL_DIR, MODEL_FILES["CLASSES"]))

        df = pd.read_csv(csv_path)

        if df.empty: return

        # Sütun isimlerini temizle

        df.columns = df.columns.str.strip()

        # Tahmin için özellikleri seç ve işle

        X = pd.DataFrame()

        for f in GOLDEN_FEATURES:
            X[f] = pd.to_numeric(df[f], errors='coerce') if f in df.columns else 0

        X.fillna(0, inplace=True);
        X.replace([np.inf, -np.inf], 0, inplace=True)

        # Tahmin Yap

        X_scaled = scaler.transform(X)

        preds = clf.predict(X_scaled)

        probs = clf.predict_proba(X_scaled)

        # Sonuçları DataFrame'e ekle

        df['AI_PREDICTION'] = [class_names[p] for p in preds]

        df['CONFIDENCE'] = [np.max(prob) for prob in probs]

        # --- (YENİ) 1. ÖZET ÇIKTI ---

        print("-" * 40)

        print(" TESPİT EDİLEN TRAFİK ÖZETİ:")

        print(df['AI_PREDICTION'].value_counts())

        print("-" * 40)

        # --- (YENİ) 2. RAPOR KAYDETME ---

        report_file = os.path.join(REPORT_DIR, f"IPS_Report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv")

        df.to_csv(report_file, index=False)

        print(f" Detaylı rapor kaydedildi: {os.path.basename(report_file)}")

        # --- 3. SALDIRI ENGELLEME (IPS) ---

        # CICFlowMeter kaynak IP kolonunu bul

        src_ip_col = "Src IP" if "Src IP" in df.columns else "Source IP"

        attacks = df[df['AI_PREDICTION'] != 'Benign']

        if not attacks.empty:

            unique_attacks = attacks['AI_PREDICTION'].unique()

            print(f"DİKKAT: {unique_attacks} saldırıları tespit edildi!")

            if src_ip_col in df.columns:

                for ip in attacks[src_ip_col].unique():
                    block_ip(ip, sudo_pass)

            else:

                print(" Uyarı: Kaynak IP kolonu bulunamadı, engelleme yapılamıyor.")

        else:

            print(" Trafik temiz, tehdit yok.")



    except Exception as e:

        print(f" Analiz Hatası: {e}")


# =============================================================================

# 4. ANA DÖNGÜ (MAIN LOOP)

# =============================================================================


def main():
    print("🛡️  HAKKI GELİŞMİŞ IPS SİSTEMİ BAŞLATILDI")

    # (YENİ) 3. OTOMATİK ARAYÜZ SEÇİMİ

    iface = pick_iface()

    if not iface:
        print("HATA: Aktif internet arayüzü bulunamadı! Kabloyu veya Wi-Fi'yi kontrol et.")

        return

    print(f" Seçilen Ağ Arayüzü: {iface}")

    sudo_pass = getpass.getpass(f" [{iface}] işlemleri için Sudo şifreni gir: ")

    cfm_tool = get_cfm_executable()

    loop_count = 1

    try:

        while True:

            print(f"\n--- [Döngü #{loop_count}] İzleme Başlıyor ({datetime.now().strftime('%H:%M:%S')}) ---")

            ts = datetime.now().strftime("%H%M%S")

            pcap_path = os.path.join(PCAP_DIR, f"live_{ts}.pcap")

            # 1. Trafik Yakala (60 sn)

            print(f"Trafik dinleniyor (60 sn)...")

            tcp_cmd = ["tcpdump", "-i", iface, "-U", "-s", "0", "-w", pcap_path]

            proc = subprocess.Popen(["sudo", "-S"] + tcp_cmd, stdin=subprocess.PIPE,

                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

            proc.stdin.write(sudo_pass + "\n");
            proc.stdin.flush()

            time.sleep(60)

            proc.terminate()

            # 2. CSV'ye Çevir

            print("Özellik çıkarımı (CICFlowMeter)...")

            before = set(glob.glob(os.path.join(CSV_DIR, "*.csv")))

            run_command([cfm_tool, pcap_path, CSV_DIR], sudo_pass=sudo_pass, cwd=CIC_BIN_DIR)

            time.sleep(3)  # Dosya yazımı için bekle

            new_files = list(set(glob.glob(os.path.join(CSV_DIR, "*.csv"))) - before)

            if new_files:

                # En son oluşturulan dosyayı al ve analiz et

                latest_csv = max(new_files, key=os.path.getmtime)

                process_and_analyze(latest_csv, sudo_pass)

            else:

                print("Uyarı: CSV oluşturulamadı")

            # 3. PCAP Temizliği (Disk dolmasın diye, istersen kaldırabilirsin)

            if os.path.exists(pcap_path):
                os.remove(pcap_path)

            loop_count += 1

            print("Bir sonraki tarama için bekleniyor...")



    except KeyboardInterrupt:

        print("\n Sistem kapatılıyor!")


if __name__ == "__main__":
    main()