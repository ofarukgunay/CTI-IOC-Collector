import requests
import csv
import os
from datetime import datetime

bugun = datetime.now().strftime("%Y-%m-%d")

# API 
ABUSE_API_KEY = "YOUR_ABUSE_CH_API_KEY"
OTX_API_KEY = "YOUR_ALIENVAULT_OTX_API_KEY"

def get_threatfox_iocs():
    print("[*] ThreatFox'tan son 24 saatin verileri çekiliyor...")
    url = "https://threatfox-api.abuse.ch/api/v1/"
    payload = {"query": "get_iocs", "days": 1}
    headers = {"API-KEY": ABUSE_API_KEY}
    
    ioc_list = []
    try:
        response = requests.post(url, json=payload, headers=headers)
        if response.status_code == 200:
            data = response.json()
            if data.get("query_status") == "ok":
                for entry in data.get("data", []):
                    ioc_list.append({
                        "Tarih": bugun,
                        "Kaynak": "ThreatFox",
                        "IOC_Tipi": entry.get("ioc_type", "Bilinmiyor"),
                        "Deger": entry.get("ioc", "Bilinmiyor"),
                        "Tehdit_Turu": entry.get("threat_type", "Bilinmiyor")
                    })
                print(f"[+] ThreatFox: {len(ioc_list)} adet IOC bulundu.")
    except Exception as e:
        print(f"[-] ThreatFox Hatası: {e}")
    return ioc_list

def get_malwarebazaar_iocs():
    print("[*] MalwareBazaar'dan son veriler çekiliyor...")
    url = "https://mb-api.abuse.ch/api/v1/"
    payload = {"query": "get_recent", "selector": "time"}
    headers = {"API-KEY": ABUSE_API_KEY}
    
    ioc_list = []
    try:
        response = requests.post(url, data=payload, headers=headers)
        if response.status_code == 200:
            data = response.json()
            if data.get("query_status") == "ok":
                for entry in data.get("data", []):
                    ioc_list.append({
                        "Tarih": bugun,
                        "Kaynak": "MalwareBazaar",
                        "IOC_Tipi": "sha256_hash",
                        "Deger": entry.get("sha256_hash", "Bilinmiyor"),
                        "Tehdit_Turu": entry.get("signature", "Bilinmiyor")
                    })
                print(f"[+] MalwareBazaar: {len(ioc_list)} adet IOC bulundu.")
    except Exception as e:
        print(f"[-] MalwareBazaar Hatası: {e}")
    return ioc_list

def get_otx_iocs():
    print("[*] AlienVault OTX'ten son raporlar çekiliyor...")
    # en güncel 10 rapor
    url = "https://otx.alienvault.com/api/v1/pulses/subscribed?limit=10"
    headers = {"X-OTX-API-KEY": OTX_API_KEY}
    
    ioc_list = []
    try:
        # OTX GET kullanıyor diğerleri POST kullanıyo 
        response = requests.get(url, headers=headers)
        if response.status_code == 200:
            data = response.json()
            if "results" in data:
                # OTX verileri Pulse(Rapor) -> Indicator(Gösterge) 
                for pulse in data["results"]:
                    tehdit_adi = pulse.get("name", "Bilinmeyen OTX Tehdidi")
                    for indicator in pulse.get("indicators", []):
                        ioc_list.append({
                            "Tarih": bugun,
                            "Kaynak": "AlienVault OTX",
                            "IOC_Tipi": indicator.get("type", "Bilinmiyor"),
                            "Deger": indicator.get("indicator", "Bilinmiyor"),
                            "Tehdit_Turu": tehdit_adi
                        })
                print(f"[+] AlienVault OTX: {len(ioc_list)} adet IOC bulundu.")
    except Exception as e:
        print(f"[-] OTX Hatası: {e}")
    return ioc_list

def csv_olustur(tum_iocler):
    klasor_adi = "Reports"
    if not os.path.exists(klasor_adi):
        os.makedirs(klasor_adi)
        
    dosya_adi = os.path.join(klasor_adi, f"Gunluk_IOC_Raporu_{bugun}.csv")
    basliklar = ["Tarih", "Kaynak", "IOC_Tipi", "Deger", "Tehdit_Turu"]
    
    with open(dosya_adi, mode="w", newline="", encoding="utf-8") as dosya:
        yazici = csv.DictWriter(dosya, fieldnames=basliklar)
        yazici.writeheader()
        yazici.writerows(tum_iocler)
        
    print(f"\n[SUCCESS] Toplam {len(tum_iocler)} adet tehdit verisi '{dosya_adi}' konumuna kaydedildi.")

if __name__ == "__main__":
    print("(CTI) Toplayıcı Başlıyor \n")
    
    threatfox = get_threatfox_iocs()
    bazaar = get_malwarebazaar_iocs()
    otx = get_otx_iocs()
    
    # Hepisini birleştiriyoz
    toplam_veri = threatfox + bazaar + otx
    
    if len(toplam_veri) > 0:
        csv_olustur(toplam_veri)
    else:
        print("[-] Geçerli veri çekilemedi CSV oluşturulmadı.")