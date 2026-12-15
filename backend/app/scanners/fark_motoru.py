def _nuclei_anahtarlari(nuclei_bolumu):
    if not nuclei_bolumu or nuclei_bolumu.get("error") or nuclei_bolumu.get("skipped"):
        return set(), {}

    anahtarlar = set()
    detaylar = {}
    for bulgu in nuclei_bolumu.get("findings", []):
        anahtar = (bulgu.get("template_id"), bulgu.get("matched_at"))
        anahtarlar.add(anahtar)
        detaylar[anahtar] = bulgu
    return anahtarlar, detaylar
def _nuclei_fark(eski_bolum, yeni_bolum):
    eski_anahtarlar, eski_detaylar = _nuclei_anahtarlari(eski_bolum)
    yeni_anahtarlar, yeni_detaylar = _nuclei_anahtarlari(yeni_bolum)

    yeni_bulgular = [yeni_detaylar[a] for a in (yeni_anahtarlar - eski_anahtarlar)]
    giderilen_bulgular = [eski_detaylar[a] for a in (eski_anahtarlar - yeni_anahtarlar)]
    degismeyen_sayisi = len(yeni_anahtarlar & eski_anahtarlar)

    return {
        "yeni_bulgular": yeni_bulgular,
        "giderilen_bulgular": giderilen_bulgular,
        "degismeyen_sayisi": degismeyen_sayisi,
    }
def _subdomain_fark(eski_result, yeni_result):
    eski_bolum = (eski_result or {}).get("subdomains") or {}
    yeni_bolum = (yeni_result or {}).get("subdomains") or {}

    eski_liste = set(eski_bolum.get("subdomains") or [])
    yeni_liste = set(yeni_bolum.get("subdomains") or [])

    return {
        "yeni_subdomainler": sorted(yeni_liste - eski_liste),
        "kaybolan_subdomainler": sorted(eski_liste - yeni_liste),
        "degismeyen_sayisi": len(yeni_liste & eski_liste),
    }
def _acik_port_seti(nmap_result):
    if not nmap_result or nmap_result.get("error") or nmap_result.get("skipped"):
        return set()

    portlar = set()
    for host in nmap_result.get("hosts", []):
        for port in host.get("ports", []):
            if port.get("state") == "open":
                portlar.add(port.get("port"))
    return portlar


def _nmap_fark(eski_result, yeni_result):
    eski_portlar = _acik_port_seti((eski_result or {}).get("nmap"))
    yeni_portlar = _acik_port_seti((yeni_result or {}).get("nmap"))

    return {
        "yeni_acilan_portlar": sorted(yeni_portlar - eski_portlar),
        "kapanan_portlar": sorted(eski_portlar - yeni_portlar),
    }
def hesapla_fark(eski_result, yeni_result):
    eski_nuclei = (eski_result or {}).get("nuclei") or {}
    yeni_nuclei = (yeni_result or {}).get("nuclei") or {}

    return {
        "nuclei": {
            "juice_shop": _nuclei_fark(
                eski_nuclei.get("nuclei_juice"), yeni_nuclei.get("nuclei_juice")
            ),
            "dvwa": _nuclei_fark(
                eski_nuclei.get("nuclei_dvwa"), yeni_nuclei.get("nuclei_dvwa")
            ),
        },
        "subdomains": _subdomain_fark(eski_result, yeni_result),
        "nmap": _nmap_fark(eski_result, yeni_result),
    }